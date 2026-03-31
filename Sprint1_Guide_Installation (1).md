# Sprint 1 – Guide d'installation Cowrie sur VM Ubuntu

## Prérequis

- VirtualBox ou VMware installé sur ta machine
- ISO Ubuntu Server 22.04 LTS : https://ubuntu.com/download/server
- Réseau de la VM en mode **Bridge** (pour que la VM ait sa propre IP sur ton réseau)

---

## Étape 1 – Créer la VM

1. Nouvelle VM → Ubuntu 64-bit
2. RAM : **2 Go minimum**
3. Disque : **20 Go**
4. Réseau : **Mode Bridge** (pas NAT — important pour recevoir de vraies connexions)
5. Installer Ubuntu Server (pas de GUI nécessaire)

---

## Étape 2 – Déplacer le vrai SSH sur un autre port

> ⚠️ À faire **avant** d'installer Cowrie, sinon tu perds l'accès à ta VM.

```bash
sudo nano /etc/ssh/sshd_config
```

Modifier la ligne :
```
Port 22
```
→
```
Port 2222
```

Redémarrer SSH :
```bash
sudo systemctl restart sshd
```

Vérifier que ça fonctionne (depuis ta machine hôte) :
```bash
ssh user@<IP_VM> -p 2222
```

---

## Étape 3 – Installer les dépendances

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y git python3 python3-venv python3-pip \
     libssl-dev libffi-dev build-essential authbind
```

---

## Étape 4 – Créer un utilisateur dédié pour Cowrie

```bash
sudo adduser --disabled-password cowrie
sudo su - cowrie
```

---

## Étape 5 – Installer Cowrie

```bash
# (en tant qu'utilisateur cowrie)
git clone https://github.com/cowrie/cowrie.git
cd cowrie

python3 -m venv cowrie-env
source cowrie-env/bin/activate

pip install --upgrade pip
pip install -r requirements.txt
```

---

## Étape 6 – Configurer Cowrie

```bash
cp etc/cowrie.cfg.dist etc/cowrie.cfg
nano etc/cowrie.cfg
```

Paramètres importants à modifier :

```ini
[honeypot]
hostname = srv-prod-01       # nom de machine affiché à l'attaquant
listen_port = 2223           # Cowrie écoute sur 2223 (on redirigera le 22 vers lui)

[output_jsonlog]
enabled = true               # active les logs JSON ← indispensable pour le Sprint 2
logfile = log/cowrie.json
```

---

## Étape 7 – Rediriger le port 22 vers Cowrie (iptables)

```bash
# Quitter l'utilisateur cowrie d'abord
exit

# Rediriger le port 22 entrant vers 2223 (où Cowrie écoute)
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2223

# Rendre la règle persistante
sudo apt install -y iptables-persistent
sudo netfilter-persistent save
```

---

## Étape 8 – Lancer Cowrie

```bash
sudo su - cowrie
cd cowrie
source cowrie-env/bin/activate
bin/cowrie start
```

Vérifier que Cowrie tourne :
```bash
bin/cowrie status
```

---

## Étape 9 – Tester

Depuis ta machine hôte (ou une autre machine sur le réseau) :

```bash
ssh root@<IP_VM>
# → Cowrie répond avec un faux shell
# Taper des commandes : ls, whoami, cat /etc/passwd...
# Taper exit pour terminer
```

Vérifier les logs générés :
```bash
# Depuis la VM, en tant que cowrie
tail -f ~/cowrie/log/cowrie.json
```

Tu devrais voir des lignes JSON comme :
```json
{"eventid": "cowrie.session.connect", "src_ip": "192.168.1.10", "session": "abc123", ...}
{"eventid": "cowrie.login.failed", "username": "root", "password": "123456", ...}
{"eventid": "cowrie.command.input", "input": "ls -la", ...}
{"eventid": "cowrie.session.closed", "duration": 12.4, ...}
```

---

## ✅ Checklist Sprint 1

- [ ] VM Ubuntu créée et accessible en SSH (port 2222)
- [ ] Cowrie installé et lancé
- [ ] Port 22 redirigé vers Cowrie via iptables
- [ ] Test de connexion au faux SSH réussi
- [ ] Logs JSON générés dans `log/cowrie.json`
- [ ] Format des logs compris → prêt pour le Sprint 2

---

## Structure des logs Cowrie (à retenir pour le Sprint 2)

Chaque ligne de `cowrie.json` est un événement JSON indépendant.
Les principaux `eventid` que tu vas exploiter :

| eventid | Contenu utile |
|---|---|
| `cowrie.session.connect` | src_ip, src_port, session |
| `cowrie.login.failed` | username, password |
| `cowrie.login.success` | username, password |
| `cowrie.command.input` | input (la commande tapée) |
| `cowrie.session.file_download` | url, filename, shasum |
| `cowrie.session.closed` | duration |
