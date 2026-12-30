#!/usr/bin/env python3
"""Utilitaire indépendant pour la XP-950, transport réseau SNMPv1."""
import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import sys
import threading
import queue

MODEL = "XP-950"
# Profil XP-950 publié dans Ircama/epson_print_conf, issue 133.
# Seuls ces octets de maintenance peuvent être modifiés.
RESET = {16: 0, 17: 0, 6: 0, 52: 94, 20: 0, 21: 0,
         18: 0, 19: 0, 53: 94, 493: 0}
READ_KEY = bytes((114, 9))
WRITE_KEY = bytes(x + 1 for x in b"Gladiolu")
BASE = (1, 3, 6, 1, 4, 1, 1248, 1, 2, 2, 44, 1, 1, 2, 1)
MODEL_OIDS = [(1,3,6,1,4,1,1248,1,2,2,1,1,1,2,1),
              (1,3,6,1,2,1,25,3,2,1,3,1),
              (1,3,6,1,2,1,1,1,0)]
SERIAL_ADDRS = range(216, 226)
BACKUP_DIR = Path.home() / "XP950-Reset" / "sauvegardes"


class PrinterError(Exception):
    pass


def private_ipv4(value):
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except (ValueError, AttributeError) as exc:
        raise PrinterError("Indique l’adresse IPv4 locale de l’imprimante.") from exc
    if not any(addr in ipaddress.IPv4Network(n) for n in
               ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise PrinterError("Seules les adresses IPv4 privées du réseau local sont autorisées.")
    return str(addr)


# Encodeur/décodeur BER minimal pour SNMPv1 GET (aucune dépendance).
def tlv(tag, value):
    n = len(value)
    if n < 128:
        size = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        size = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + size + value


def int_tlv(n):
    if n < 0:
        raise ValueError("entier négatif non pris en charge")
    payload = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    if payload[0] & 128:
        payload = b"\0" + payload
    return tlv(2, payload)


def base128(n):
    if n < 0:
        raise ValueError("OID négatif")
    out = bytearray([n & 127])
    n >>= 7
    while n:
        out.insert(0, (n & 127) | 128)
        n >>= 7
    return bytes(out)


def oid_payload(oid):
    return base128(oid[0] * 40 + oid[1]) + b"".join(base128(x) for x in oid[2:])


def encode_request(request_id, oid):
    vb = tlv(0x30, tlv(6, oid_payload(oid)) + tlv(5, b""))
    pdu = tlv(0xA0, int_tlv(request_id) + int_tlv(0) + int_tlv(0) + tlv(0x30, vb))
    return tlv(0x30, int_tlv(0) + tlv(4, b"public") + pdu)


class BER:
    def __init__(self, data):
        self.data = memoryview(data)
        self.pos = 0

    def take(self, expected=None):
        d, p = self.data, self.pos
        if p + 2 > len(d):
            raise PrinterError("Paquet SNMP tronqué.")
        tag, n = d[p], d[p+1]
        p += 2
        if n & 128:
            k = n & 127
            if k == 0 or k > 4 or p + k > len(d):
                raise PrinterError("Longueur BER invalide.")
            n = int.from_bytes(d[p:p+k], "big")
            p += k
        if p + n > len(d) or (expected is not None and tag != expected):
            raise PrinterError("Structure BER inattendue.")
        self.pos = p + n
        return tag, bytes(d[p:p+n])

    def nested(self, tag):
        return BER(self.take(tag)[1])

    def number(self):
        raw = self.take(2)[1]
        if not raw or len(raw) > 5:
            raise PrinterError("Entier SNMP invalide.")
        return int.from_bytes(raw, "big", signed=True)

    def done(self):
        if self.pos != len(self.data):
            raise PrinterError("Données supplémentaires dans la réponse SNMP.")


def decode_response(data, request_id, oid):
    root = BER(data)
    msg = root.nested(0x30)
    root.done()
    if msg.number() != 0 or msg.take(4)[1] != b"public":
        raise PrinterError("Version ou communauté SNMP inattendue.")
    pdu = msg.nested(0xA2)
    msg.done()
    if pdu.number() != request_id:
        raise PrinterError("Identifiant de réponse SNMP différent.")
    error, index = pdu.number(), pdu.number()
    if error or index:
        raise PrinterError(f"Requête SNMP refusée (code {error}, index {index}).")
    vbs = pdu.nested(0x30)
    pdu.done()
    vb = vbs.nested(0x30)
    vbs.done()
    if vb.take(6)[1] != oid_payload(oid):
        raise PrinterError("OID retourné différent de celui demandé.")
    val = vb.take(4)[1]
    vb.done()
    return val


def command_oid(cmd, payload):
    return BASE + tuple(cmd.encode("ascii") + struct.pack("<H", len(payload)) + payload)


def read_oid(addr):
    return command_oid("||", READ_KEY + b"\x41\xbe\xa0" + struct.pack("<H", addr))


def write_oid(addr, val):
    if RESET.get(addr) != val or addr not in RESET:
        raise PrinterError("Écriture hors du profil XP-950 interdite.")
    return command_oid("||", READ_KEY + b"\x42\xbd\x21" +
                       struct.pack("<H", addr) + bytes([val]) + WRITE_KEY)


class SNMP:
    def __init__(self, ip, timeout=1.5):
        self.ip = private_ipv4(ip)
        self.timeout = timeout

    def get(self, oid, *, write=False):
        request_id = secrets.randbelow(2**30 - 1) + 1
        packet = encode_request(request_id, oid)
        # Requêtes de lecture réessayables; une écriture n’est jamais renvoyée.
        for _ in range(1 if write else 2):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(self.timeout)
                    sock.connect((self.ip, 161))
                    sock.send(packet)
                    return decode_response(sock.recv(65535), request_id, oid)
            except TimeoutError:
                continue
            except OSError as exc:
                raise PrinterError(f"Erreur réseau : {exc}") from exc
        raise PrinterError("Pas de réponse SNMP de l’imprimante (UDP 161).")


def parse_status(raw):
    end = raw.find(b"BDC ST2\r\n")
    if end < 0:
        raise PrinterError("Le bloc d’état Epson ST2 est absent.")
    pos = end + len(b"BDC ST2\r\n")
    if pos + 2 > len(raw):
        raise PrinterError("Bloc d’état Epson tronqué.")
    n = int.from_bytes(raw[pos:pos+2], "little")
    body = raw[pos+2:]
    if n != len(body):
        raise PrinterError("Longueur du bloc d’état Epson invalide.")
    out = {"etat": None, "erreur": None, "tampons": [], "serie": None}
    while body:
        if len(body) < 2:
            raise PrinterError("Bloc d’état incomplet.")
        kind, length = body[:2]
        item, body = body[2:2+length], body[2+length:]
        if len(item) != length:
            raise PrinterError("Champ d’état incomplet.")
        if kind == 1 and item:
            out["etat"] = item[0]
        elif kind == 2 and item:
            out["erreur"] = item[0]
        elif kind == 0x37 and len(item) >= 2 and item[0] in (1, 2):
            step = item[0]
            if (len(item) - 1) % step:
                raise PrinterError("Champ tampons incohérent.")
            out["tampons"] = list(item[1::step])
        elif kind == 0x40:
            out["serie"] = item.decode("ascii", "replace").strip("\0 ")
    if out["etat"] is None:
        raise PrinterError("État réel de l’imprimante indisponible.")
    return out


class XP950:
    def __init__(self, ip, transport=None):
        self.ip = private_ipv4(ip)
        self.transport = transport if transport is not None else SNMP(ip)

    def model(self):
        names = []
        for oid in MODEL_OIDS:
            try:
                name = self.transport.get(oid).decode("ascii", "replace").strip("\0 ")
                names.append(name)
                if re.fullmatch(r"(?:EPSON\s+)?XP[- ]950(?:\s+Series)?", name, re.I):
                    return name
            except PrinterError:
                pass
        raise PrinterError("Modèle XP-950 non confirmé. Aucune écriture permise. "
                           + ("Réponses : " + " / ".join(names) if names else "Vérifie IP et Wi-Fi."))

    def status(self):
        return parse_status(self.transport.get(command_oid("st", b"\x01")))

    def read(self, addr):
        response = self.transport.get(read_oid(addr))
        match = re.search(rb"EE:([0-9A-Fa-f]{4})([0-9A-Fa-f]{2});", response)
        if not match or int(match[1], 16) != addr:
            raise PrinterError(f"Lecture EEPROM non confirmée (adresse {addr}).")
        return int(match[2], 16)

    def snapshot(self):
        name = self.model()
        status = self.status()
        serial = bytes(self.read(a) for a in SERIAL_ADDRS).decode("ascii", "replace").strip("\0 ")
        if not re.fullmatch(r"[A-Za-z0-9]{6,20}", serial):
            raise PrinterError("Numéro de série EEPROM non validé.")
        if status["serie"] and status["serie"] != serial:
            raise PrinterError("Numéros de série incohérents. Aucun reset.")
        registers = {str(a): self.read(a) for a in RESET}
        return {"ip": self.ip, "modele": name, "serie": serial,
                "date": dt.datetime.now(dt.timezone.utc).isoformat(),
                "etat": status, "eeprom": registers}

    def write(self, addr, value):
        if self.read(addr) == value:
            return False
        answer = self.transport.get(write_oid(addr, value), write=True)
        if b":OK;" not in answer:
            raise PrinterError(f"Écriture refusée à l’adresse {addr}.")
        if self.read(addr) != value:
            raise PrinterError(f"Écriture non enregistrée à l’adresse {addr}. "
                               "Firmware possiblement verrouillé. Arrêt sans nouvelle tentative.")
        return True

    def temporary(self, serial):
        payload = b"\x01\x00" + hashlib.sha1(serial.encode("ascii")).digest()
        answer = self.transport.get(command_oid("rw", payload), write=True)
        if not (b"rw:" in answer and b":OK;" in answer):
            raise PrinterError("Réinitialisation temporaire non confirmée.")


def maintenance_required(snap):
    state = snap["etat"]
    return state["erreur"] == 0x10 or 2 in state["tampons"] or (
        state["erreur"] == 0x41 and 1 in state["tampons"])


def backup(snap, folder=BACKUP_DIR):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    file = folder / ("XP950_" + snap["serie"] + "_" +
                     dt.datetime.now().strftime("%Y%m%d_%H%M%S_%f") + ".json")
    with file.open("x", encoding="utf-8") as handle:
        json.dump(snap, handle, ensure_ascii=False, indent=2)
        handle.flush()
        os.fsync(handle.fileno())
    return file


def reset(printer, previous, mode, pads_replaced=False, folder=BACKUP_DIR, emit=print):
    if mode not in ("full", "temporary"):
        raise PrinterError("Mode inconnu.")
    if not pads_replaced:
        raise PrinterError("Maintenance physique des tampons non confirmée.")
    current = printer.snapshot()
    if previous["serie"] != current["serie"] or previous["ip"] != current["ip"]:
        raise PrinterError("L’imprimante a changé depuis le diagnostic. Opération annulée.")
    if not maintenance_required(current):
        raise PrinterError("Aucune saturation confirmée dans l’état réel. Reset refusé.")
    file = backup(current, folder)
    emit(f"Sauvegarde créée : {file}")
    try:
        if mode == "full":
            changed = 0
            for addr, value in RESET.items():
                changed += printer.write(addr, value)
                emit(f"Octet {addr} : valeur contrôlée.")
            after = printer.snapshot()
            if after["serie"] != current["serie"]:
                raise PrinterError("Identité modifiée.")
            if any(after["eeprom"][str(a)] != v for a, v in RESET.items()):
                raise PrinterError("Vérification finale des octets en échec.")
            if not changed:
                raise PrinterError("Aucun octet n’a changé : remise à zéro non démontrée.")
            emit("Valeurs de remise à zéro relues et vérifiées.")
        else:
            printer.temporary(current["serie"])
            after = printer.snapshot()
            if after["serie"] != current["serie"] or after["eeprom"] == current["eeprom"]:
                raise PrinterError("Effet temporaire non démontré par la relecture.")
            emit("Modification temporaire constatée. Ce n’est PAS une remise à zéro.")
    except Exception as exc:
        raise PrinterError(f"Opération interrompue ; état final non garanti. {exc}\n"
                           f"Conserve la sauvegarde {file}. Ne relance pas en boucle.") from exc
    emit("Éteins avec le bouton, attends 10 secondes, rallume puis relance le diagnostic.")
    emit("Le déblocage n’est confirmé que si l’imprimante revient à l’état prêt sans erreur.")
    return after


def describe(snap):
    state = snap["etat"]
    labels = {0: "non plein", 1: "presque plein", 2: "plein"}
    status = {0: "erreur", 1: "impression", 2: "occupée", 3: "en attente", 4: "prête",
              5:"pause", 7:"nettoyage", 10:"arrêt"}
    err = state["erreur"]
    error = "aucune signalée" if err is None else {
        0x10: "saturation des tampons", 0x41: "maintenance demandée",
        0x4A: "tampon presque plein"}.get(err, f"code 0x{err:02X}")
    items = [f"Modèle : {snap['modele']}", f"IP : {snap['ip']}", f"Série : {snap['serie']}",
             f"État : {status.get(state['etat'], str(state['etat']))}", f"Erreur : {error}"]
    for i, v in enumerate(state["tampons"], 1):
        items.append(f"Tampon {i} : {labels.get(v, 'inconnu (' + str(v) + ')')}")
    items.append("Octets de maintenance : " + ", ".join(f"{a}={v}" for a,v in snap["eeprom"].items()))
    if state["etat"] == 4 and err is None and 2 not in state["tampons"]:
        items.append("Imprimante prête, sans saturation signalée.")
    return "\n".join(items)


def gui():
    import tkinter as tk
    from tkinter import ttk, messagebox
    root = tk.Tk()
    root.title("XP-950 • Maintenance")
    root.geometry("730x580")
    root.minsize(630, 480)
    frame = ttk.Frame(root, padding=20)
    frame.pack(fill="both", expand=True)
    ttk.Label(frame, text="Maintenance XP-950", font=("TkDefaultFont", 20, "bold")).pack(anchor="w")
    ttk.Label(frame, text="Connexion Wi-Fi / réseau local • Epson XP-950 uniquement").pack(anchor="w", pady=(1, 13))
    row = ttk.Frame(frame)
    row.pack(fill="x")
    ttk.Label(row, text="Adresse IP de l’imprimante").pack(side="left")
    ip = tk.StringVar()
    entry = ttk.Entry(row, textvariable=ip, width=20)
    entry.pack(side="left", padx=10)
    entry.focus_set()
    check = tk.BooleanVar()
    confirmed = ttk.Checkbutton(frame, variable=check,
                text="Je confirme avoir remplacé les tampons d’encre usagée.")
    confirmed.pack(anchor="w", pady=12)
    status = tk.StringVar(value="En attente d’un diagnostic")
    ttk.Label(frame, textvariable=status, font=("TkDefaultFont", 10, "bold")).pack(anchor="w", pady=(4, 8))
    output = tk.Text(frame, height=13, wrap="word", state="disabled", padx=9, pady=9)
    output.pack(fill="both", expand=True)
    buttons = ttk.Frame(frame)
    buttons.pack(fill="x", pady=(12, 0))
    q = queue.Queue()
    ctx = {"snapshot": None, "working": False, "attempted": False, "target": None}

    def log(s):
        output.configure(state="normal")
        output.insert("end", s + "\n")
        output.see("end")
        output.configure(state="disabled")

    def refresh(*_):
        busy = ctx["working"]
        can = (not busy and not ctx["attempted"] and check.get() and ctx["snapshot"]
               and ctx["snapshot"]["ip"] == ip.get().strip()
               and maintenance_required(ctx["snapshot"]))
        diag.configure(state="disabled" if busy else "normal")
        full.configure(state="normal" if can else "disabled")
        temp.configure(state="normal" if can else "disabled")
        entry.configure(state="disabled" if busy else "normal")
        confirmed.configure(state="disabled" if busy else "normal")

    def work(kind):
        try:
            target = private_ipv4(ip.get())
        except PrinterError as e:
            messagebox.showerror("Adresse réseau", str(e)); return
        prev, ok = ctx["snapshot"], check.get()
        if kind != "read":
            if kind == "temporary":
                msg = ("Cette commande ne remet pas les compteurs à zéro. Elle modifie "
                       "temporairement le seuil de maintenance. Utilise-la uniquement "
                       "après remplacement des tampons. Continuer ?")
            else:
                msg = ("Le logiciel sauvegarde les octets puis tente leur remise à zéro. "
                       "Certains firmwares refusent l’écriture. Ne coupe pas l’alimentation. Continuer ?")
            if not ok or not prev or not messagebox.askyesno("Confirmer", msg):
                return
            ctx["attempted"] = True
        ctx["working"] = True
        status.set("Communication en cours…")
        refresh()
        def worker():
            try:
                printer = XP950(target)
                if kind == "read":
                    result = printer.snapshot()
                    q.put(("log", describe(result)))
                else:
                    result = reset(printer, prev, kind, ok, emit=lambda s: q.put(("log", s)))
                    q.put(("log", describe(result)))
                q.put(("done", (kind, result, None)))
            except Exception as e:
                q.put(("done", (kind, None, str(e))))
        threading.Thread(target=worker, daemon=True).start()

    def poll():
        try:
            while True:
                k, data = q.get_nowait()
                if k == "log": log(data)
                else:
                    kind, snap, error = data
                    ctx["working"] = False
                    ctx["snapshot"] = snap
                    if error:
                        status.set("Opération non confirmée")
                        log("ERREUR : " + error)
                    else:
                        status.set("Diagnostic terminé" if kind == "read"
                                   else "Écritures contrôlées • redémarrage nécessaire")
                        # Jamais de nouvelle tentative automatique; fermer/réouvrir
                        # après redémarrage seulement si un diagnostic le justifie.
                    refresh()
        except queue.Empty:
            pass
        root.after(100, poll)

    diag = ttk.Button(buttons, text="Lire l’état", command=lambda: work("read"))
    diag.pack(side="left")
    full = ttk.Button(buttons, text="Remise à zéro", command=lambda: work("full"))
    full.pack(side="left", padx=6)
    temp = ttk.Button(buttons, text="Déblocage temporaire", command=lambda: work("temporary"))
    temp.pack(side="left")
    def close():
        if ctx["working"]:
            messagebox.showinfo("Communication en cours", "Attends la fin de l’opération.")
        else:
            root.destroy()
    root.protocol("WM_DELETE_WINDOW", close)
    ip.trace_add("write", refresh)
    check.trace_add("write", refresh)
    refresh()
    poll()
    root.mainloop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ip", help="adresse IPv4 privée de la XP-950")
    parser.add_argument("--action", choices=["read","full","temporary"], default="read")
    args = parser.parse_args()
    if not args.ip:
        if args.action != "read":
            parser.error("--ip est requis pour réinitialiser")
        try: gui()
        except ImportError:
            print("Tkinter est indisponible. Utilise --ip ADRESSE --action read.", file=sys.stderr)
            return 1
        return 0
    try:
        printer = XP950(args.ip)
        snap = printer.snapshot()
        print(describe(snap))
        if args.action != "read":
            if input("As-tu remplacé les tampons ? Tape REMPLACES pour confirmer : ") != "REMPLACES":
                print("Annulé."); return 1
            if args.action == "temporary":
                print("Attention : déblocage temporaire, pas une remise à zéro des compteurs.")
            if input("Tape RESET pour confirmer l’écriture : ") != "RESET":
                print("Annulé."); return 1
            after = reset(printer, snap, args.action, True)
            print(describe(after))
        return 0
    except (PrinterError, OSError, EOFError) as exc:
        print("Échec :", exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
