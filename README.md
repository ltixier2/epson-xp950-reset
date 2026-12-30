# XP-950 Maintenance — v0.1

Utilitaire indépendant, en français, exclusivement pour **Epson Expression Photo XP-950**.
Il communique en réseau local avec la propre interface de maintenance de l'imprimante
(SNMPv1), sans compte, sans clé payante, sans accès Internet et sans logiciel commercial.

**Version expérimentale.** Le protocole est établi à partir de données d'interopérabilité
publiques. Les 20 tests automatisés sont passés sur des simulations, et l'utilisateur a confirmé que cette version fonctionne sur sa
XP-950 réelle. Certains firmwares refusent les
écritures. Ce logiciel n'est ni affilié à Epson ni une copie de WIC Reset Utility.

## 1. Avant tout reset

- Remplacer les tampons d'encre usagée et vérifier l'absence de fuite. Le reset logiciel
  ne retire aucune encre de l'imprimante.
- Allumer l'imprimante et la connecter au même réseau local que l'ordinateur.
- Récupérer son IPv4 privée dans les réglages réseau de l'imprimante ou dans la liste
  des équipements de la box (par exemple 192.168.1.50).
- Arrêter les impressions et les utilitaires Epson qui interrogent l'imprimante.
- Ne pas couper l'alimentation pendant une opération d'écriture.

## 2. Démarrage

Python 3.10+ avec Tkinter est recommandé. Aucune bibliothèque Python supplémentaire.
Sur macOS ou Linux, ouvrir un terminal dans le dossier décompressé et lancer :

```bash
python3 reset_xp950.py
```

Sous Windows :

```powershell
py -3 reset_xp950.py
```

Tu peux aussi utiliser le fichier `Lancer-Windows.bat`. Sous macOS, le fichier `Lancer-Mac.command` permet également le lancement. En cas de problème
avec Tkinter, installer la distribution Python officielle (python.org) ou utiliser le
mode terminal expliqué ci-dessous. Sur Linux, selon la distribution, installer
le paquet python3-tk pour l'interface graphique.

## 3. Diagnostic puis intervention

1. Saisir l'adresse IP et cliquer **Lire l'état** (aucune écriture).
2. Confirmer le modèle et la saturation dans les résultats. Les valeurs EEPROM
   brutes sont affichées volontairement à la place de pourcentages dont le calcul
   n'a pas été validé sur tous les firmwares de cette imprimante.
3. Seulement après avoir procédé à l'entretien physique des tampons, cocher la
   confirmation, puis choisir **Remise à zéro** et confirmer.
4. Si l'écriture se termine et les valeurs sont effectivement vérifiées, éteindre
   avec le bouton, attendre 10 secondes et rallumer.
5. Cliquer **Lire l'état** à nouveau. Le déblocage est confirmé seulement lorsque
   le diagnostic indique que l'imprimante est prête, sans saturation ni erreur.

Le bouton **Déblocage temporaire** utilise une autre commande de maintenance documentée
pour ce modèle. Il n'effectue pas une remise à zéro à 0 % et peut modifier le seuil
de maintenance. Ne pas l'utiliser comme moyen de prolonger l'usage de tampons saturés.
Si le reset complet est refusé avec certitude et qu'aucune modification partielle
n'est suspectée, il peut être essayé séparément après entretien physique, redémarrage
et nouveau diagnostic. En cas de doute, consulter un réparateur.

Si une écriture est refusée ou n'est pas relue correctement, le logiciel s'arrête,
sans réessayer automatiquement. Des modifications partielles sont possibles :
conserver le fichier de sauvegarde et ne pas multiplier les essais.

## 4. Sauvegardes et limites

Chaque opération exige :
- une identification XP-950 provenant de l'imprimante;
- un numéro de série lu dans l'EEPROM, contrôlé par rapport au statut lorsque disponible;
- une saturation/alarme de maintenance cohérente;
- un nouveau diagnostic juste avant l'intervention;
- une sauvegarde JSON des octets de maintenance du profil avant la moindre écriture.

Sauvegardes : `~/XP950-Reset/sauvegardes/` (dans ton dossier personnel).
Ce n'est pas une sauvegarde complète de l'EEPROM; aucune restauration aveugle
ou modification arbitraire n'est proposée. Les sauvegardes peuvent être utiles à
un réparateur. Ne pas publier le numéro de série.

La version 0.1 fonctionne **uniquement via réseau local IPv4 privé (UDP 161)**, pas
via câble USB. Si l'imprimante ne répond pas, vérifier l'IP, le réseau, le pare-feu
et le service SNMP; certains firmwares peuvent bloquer ce protocole. La compatibilité avec tous les firmwares n'est pas garantie.

## 5. Mode terminal (sans Tkinter)

La lecture est la commande par défaut, sans écriture :

```bash
python3 reset_xp950.py --ip 192.168.1.50 --action read
```

Après entretien et si le diagnostic est cohérent, intervention explicite :

```bash
python3 reset_xp950.py --ip 192.168.1.50 --action full
```

Remplacer `python3` par `py -3` sous Windows. Deux confirmations demandées
avant toute commande d'écriture. Les exemples d'IP ne sont pas l'IP réelle de ton appareil.

Pour déblocage temporaire seulement : `--action temporary`.

## 6. Tests et références

```bash
python3 -m unittest -v
```

Les tests couvrent notamment les paquets SNMP, l'identité, les erreurs, le refus
d'écriture, la sauvegarde préalable, la relecture des valeurs et le refus
d'une intervention sans entretien confirmé. Ils utilisent une imprimante simulée.

Références techniques (protocole et profil de maintenance publics) :
- https://github.com/Ircama/epson_print_conf
- https://github.com/Ircama/epson_print_conf/issues/133 (profil XP-950, firmware PG20IB,
  reset temporaire constaté, diviseurs non fiables et écritures potentiellement ignorées).
- https://github.com/Ircama/epson_print_conf/blob/HEAD/epson_print_conf.py
  (interface SNMP Epson, formats des OID et statut ST2).

L'application est implémentée indépendamment; elle n'incorpore pas WIC Reset Utility.
