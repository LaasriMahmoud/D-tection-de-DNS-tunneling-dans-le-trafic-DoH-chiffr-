# Donne a Claude l'acces SSH aux deux VM du lab DoH.
# 1. cree la cle doh_lab si elle n'existe pas
# 2. l'installe sur chaque VM et autorise sudo sans mot de passe (a retirer en fin de projet)
# Le mot de passe de la VM est tape par l'utilisateur ; il n'est enregistre nulle part.

$cle = Join-Path $HOME ".ssh\doh_lab"
if (-not (Test-Path $cle)) {
    ssh-keygen -q -t ed25519 -f $cle -C doh-lab -N '""'
    if (-not (Test-Path $cle)) { Write-Host "ECHEC : cle non creee" -ForegroundColor Red; exit 1 }
}
$pub = (Get-Content "$cle.pub" -Raw).Trim()

foreach ($vm in @(@("CLIENT", "192.168.56.10"), @("SERVEUR", "192.168.56.30"))) {
    $nom = $vm[0]; $ip = $vm[1]
    Write-Host ""
    Write-Host "=== $nom ($ip) : tapez le mot de passe de la VM a chaque demande (2 fois) ===" -ForegroundColor Cyan
    $cmd = "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && " +
           "(grep -qF '$pub' ~/.ssh/authorized_keys || echo '$pub' >> ~/.ssh/authorized_keys) && " +
           "chmod 600 ~/.ssh/authorized_keys && " +
           "echo 'mahmoud ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/doh-lab > /dev/null && " +
           "sudo chmod 440 /etc/sudoers.d/doh-lab"
    ssh -t -o StrictHostKeyChecking=ask "mahmoud@$ip" $cmd

    $test = ssh -i $cle -o IdentitiesOnly=yes -o BatchMode=yes "mahmoud@$ip" "sudo -n true && echo ACCES_OK"
    if ($test -match "ACCES_OK") { Write-Host "$nom : OK" -ForegroundColor Green }
    else { Write-Host "$nom : ECHEC, copiez ce qui s'affiche au-dessus" -ForegroundColor Red }
}
