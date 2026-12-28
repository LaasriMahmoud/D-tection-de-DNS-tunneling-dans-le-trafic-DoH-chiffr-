# Démarrer tout le projet soi-même

Procédure complète et vérifiée pour relancer le banc d'essai et le dashboard
temps réel. VM cliente = `192.168.56.10`, VM serveur = `192.168.56.30`,
utilisateur `mahmoud`, clé SSH `~/.ssh/doh_lab`.

> Toutes les commandes PowerShell ci-dessous se lancent depuis la racine du
> projet (`C:\Users\slima\Desktop\mahmoud_claude\project`).

---

## 1. Démarrer les deux VM

Soit depuis **VMware Workstation** (ouvrir les deux VM et cliquer *Démarrer*),
soit en ligne de commande :

```powershell
& "C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe" start "C:\Users\slima\Documents\Virtual Machines\Ubuntu 64-bit\Ubuntu 64-bit.vmx" nogui
```

```powershell
& "C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe" start "C:\Users\slima\Documents\Virtual Machines\VM1-Attaquant\VM1-Attaquant.vmx" nogui
```

Attendre ~30 s que les VM démarrent, puis vérifier le SSH :

```powershell
ssh -i $HOME\.ssh\doh_lab mahmoud@192.168.56.30 "echo serveur ok"
```

```powershell
ssh -i $HOME\.ssh\doh_lab mahmoud@192.168.56.10 "echo client ok"
```

## 2. Monter le serveur

Le `start` **ne rend pas la main** (il garde le serveur dnscat2 au premier
plan) : on le lance donc détaché avec `nohup`. La première fois, `setup` peut
prendre plusieurs minutes (installation).

```powershell
ssh -i $HOME\.ssh\doh_lab mahmoud@192.168.56.30 "cd ~/lab && bash serveur.sh setup && nohup bash serveur.sh start > ~/serveur.log 2>&1 & sleep 3; echo serveur demarre"
```

Vérifier que les services écoutent (dnsdist:443 + quatre tunnels 5301-5304) :

```powershell
ssh -i $HOME\.ssh\doh_lab mahmoud@192.168.56.30 "sudo ss -tulnp | grep -E ':443|:530'"
```

## 3. Monter le client

```powershell
ssh -i $HOME\.ssh\doh_lab mahmoud@192.168.56.10 "cd ~/lab && bash client.sh setup && bash client.sh start; echo client demarre"
```

Vérifier la résolution DoH de bout en bout (doit renvoyer une IP) :

```powershell
ssh -i $HOME\.ssh\doh_lab mahmoud@192.168.56.10 "dig @127.0.0.1 example.com +short"
```

## 4. Lancer le dashboard temps réel

```powershell
.venv\Scripts\streamlit run src/dashboard.py
```

Il s'ouvre dans le navigateur (http://localhost:8501). Dans la **barre latérale** :

1. **▶ Démarrer** — lance la capture continue sur la VM cliente.
2. **🌀 benin** — génère du trafic de navigation : la plupart des flux restent « Normal » (du bleu), avec quelques faux positifs.
3. **🌀 iodine** (ou dnscat2) — lance un tunnel : les flux « Tunnel » apparaissent en rouge, le taux de signalement monte.

Les KPI, les graphiques et le tableau se mettent à jour tout seuls (quasi temps
réel : un flux n'est jugé qu'une fois terminé, coupure ~120 s).

## 5. Tout arrêter

```powershell
ssh -i $HOME\.ssh\doh_lab mahmoud@192.168.56.10 "sudo pkill tcpdump; sudo pkill -f scenario.sh; sudo pkill iodine; true"
```

```powershell
& "C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe" stop "C:\Users\slima\Documents\Virtual Machines\Ubuntu 64-bit\Ubuntu 64-bit.vmx" soft
```

```powershell
& "C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe" stop "C:\Users\slima\Documents\Virtual Machines\VM1-Attaquant\VM1-Attaquant.vmx" soft
```

(Fermer la fenêtre du dashboard avec Ctrl-C dans le terminal Streamlit.)

---

## En cas de pépin

| Symptôme | Cause et solution |
|---|---|
| `set: pipefail: invalid option name` | Scripts en CRLF : `ssh … mahmoud@IP "sed -i 's/\r$//' ~/lab/*.sh ~/capture_live.sh"` |
| Dashboard « En attente de trafic » | VM éteintes / lab non monté : refaire les étapes 1 à 3 |
| Capture qui s'arrête au bout de ~20 s | tcpdump sans `-Z root` : déjà corrigé dans `capture_live.sh` (ne pas retirer `-Z root`) |
| `dig` sans réponse | Le client ne passe pas par le proxy : relancer `bash client.sh start` |
| Pas de trafic bénin | Chromium est « best effort » ; les rafales `dig` suffisent, relancer **🌀 benin** |
| Démo sans VM (secours) | Montrer les captures du **chapitre 9** du rapport (résultats réels déjà obtenus) |

## Ordre de passage conseillé le jour J

1. **Rapport PDF** (`rapport_latex/main.pdf`) — sujet et plan (2 min).
2. **Notebook 02** — la preuve des 4 fuites, 99 % illusoire → score honnête (3 min).
3. **Dashboard temps réel** — benin puis iodine ; commenter le fossé de domaine (4-5 min).
4. **Dépôt GitHub** — projet versionné et partagé (1 min).
