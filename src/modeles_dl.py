"""Modèles d'apprentissage profond (PyTorch) emballés à la façon de scikit-learn.

Chaque classe expose `fit(X, y, sample_weight=None)` et `predict_proba(X)`, si bien qu'elle
se branche sur exactement le même protocole d'évaluation que les modèles classiques
(`modeles.entrainer` / `modeles.proba`) : aucune fuite, même seuil réglé sur la validation.

Trois architectures, volontairement différentes, sur les mêmes variables de flux :
  * MLP profond      : perceptron multicouche (128-64-32) avec BatchNorm + Dropout ;
  * CNN 1D           : convolutions 1D traitant le vecteur de variables comme un signal ;
  * FT-Transformer   : chaque variable devient un jeton, l'attention les met en relation.

Le pré-traitement (log1p) est déjà fait en amont par `canonique.transformer` ; on ajoute
ici une standardisation (moyenne/écart-type appris sur le train uniquement).
"""
from __future__ import annotations

import numpy as np

GRAINE = 42


def _np(X):
    """DataFrame ou ndarray -> float32 contigu."""
    return np.ascontiguousarray(getattr(X, "values", X), dtype=np.float32)


class _ReseauTorch:
    """Base commune : standardisation, boucle d'entraînement, arrêt anticipé, probabilités.

    Sous-classe : implémenter `_construire(d)` qui renvoie un module dont la sortie est un
    logit par exemple (forme (n, 1) ou (n,)).
    """

    def __init__(self, epochs=120, patience=12, lot=512, lr=1e-3, poids_decroissance=1e-4,
                 part_val=0.15, graine=GRAINE):
        self.epochs, self.patience, self.lot = epochs, patience, lot
        self.lr, self.poids_decroissance = lr, poids_decroissance
        self.part_val, self.graine = part_val, graine

    # --- à spécialiser ---
    def _construire(self, d):  # pragma: no cover - redéfini par les sous-classes
        raise NotImplementedError

    # --- pipeline commun ---
    def fit(self, X, y, sample_weight=None):
        import torch

        torch.manual_seed(self.graine)
        np.random.seed(self.graine)
        X, y = _np(X), np.asarray(y, dtype=np.float32)
        self.moy_ = X.mean(0)
        self.ec_ = X.std(0)
        self.ec_[self.ec_ == 0] = 1.0
        Xs = (X - self.moy_) / self.ec_
        w = np.ones(len(y), dtype=np.float32) if sample_weight is None else np.asarray(sample_weight, np.float32)

        # petit découpage interne train/val pour l'arrêt anticipé (stratifié)
        rng = np.random.default_rng(self.graine)
        idx = rng.permutation(len(y))
        n_val = max(1, int(len(y) * self.part_val))
        iv, it = idx[:n_val], idx[n_val:]

        self.net_ = self._construire(Xs.shape[1])
        opt = torch.optim.Adam(self.net_.parameters(), lr=self.lr, weight_decay=self.poids_decroissance)
        perte = torch.nn.BCEWithLogitsLoss(reduction="none")

        def tenseur(a):
            return torch.from_numpy(np.ascontiguousarray(a))

        Xt, yt, wt = tenseur(Xs[it]), tenseur(y[it]), tenseur(w[it])
        Xv, yv = tenseur(Xs[iv]), tenseur(y[iv])

        meilleure, attente, etat = np.inf, 0, None
        for _ in range(self.epochs):
            self.net_.train()
            ordre = torch.randperm(len(it))
            for deb in range(0, len(it), self.lot):
                b = ordre[deb:deb + self.lot]
                opt.zero_grad()
                logit = self.net_(Xt[b]).reshape(-1)
                p = perte(logit, yt[b])
                (p * wt[b]).mean().backward()
                opt.step()
            self.net_.eval()
            with torch.no_grad():
                lv = perte(self.net_(Xv).reshape(-1), yv).mean().item()
            if lv < meilleure - 1e-4:
                meilleure, attente = lv, 0
                etat = {k: v.detach().clone() for k, v in self.net_.state_dict().items()}
            else:
                attente += 1
                if attente >= self.patience:
                    break
        if etat is not None:
            self.net_.load_state_dict(etat)
        return self

    def predict_proba(self, X):
        import torch

        Xs = (_np(X) - self.moy_) / self.ec_
        self.net_.eval()
        with torch.no_grad():
            p = torch.sigmoid(self.net_(torch.from_numpy(np.ascontiguousarray(Xs))).reshape(-1)).numpy()
        return np.column_stack([1 - p, p])

    def predict(self, X):
        return (self.predict_proba(X)[:, 1] >= 0.5).astype(int)


class MLPProfond(_ReseauTorch):
    """Perceptron multicouche 128-64-32 avec BatchNorm et Dropout."""

    def _construire(self, d):
        import torch.nn as nn

        def bloc(e, s, p=0.3):
            return [nn.Linear(e, s), nn.BatchNorm1d(s), nn.ReLU(), nn.Dropout(p)]

        return nn.Sequential(*bloc(d, 128), *bloc(128, 64), *bloc(64, 32, 0.2), nn.Linear(32, 1))


class CNN1D(_ReseauTorch):
    """Convolutions 1D : le vecteur de variables est vu comme un signal à une voie."""

    def _construire(self, d):
        import torch
        import torch.nn as nn

        class Net(nn.Module):
            def __init__(self):
                super().__init__()
                self.conv = nn.Sequential(
                    nn.Conv1d(1, 32, 3, padding=1), nn.BatchNorm1d(32), nn.ReLU(),
                    nn.Conv1d(32, 64, 3, padding=1), nn.BatchNorm1d(64), nn.ReLU(),
                    nn.AdaptiveAvgPool1d(1))
                self.tete = nn.Sequential(nn.Flatten(), nn.Linear(64, 32), nn.ReLU(),
                                          nn.Dropout(0.2), nn.Linear(32, 1))

            def forward(self, x):
                return self.tete(self.conv(x.unsqueeze(1)))

        return Net()


class FTTransformer(_ReseauTorch):
    """FT-Transformer compact : chaque variable -> un jeton, attention entre variables, tête sur [CLS]."""

    def __init__(self, emb=32, tetes=4, couches=2, **kw):
        super().__init__(**kw)
        self.emb, self.tetes, self.couches = emb, tetes, couches

    def _construire(self, d):
        import torch
        import torch.nn as nn

        emb, tetes, couches = self.emb, self.tetes, self.couches

        class Net(nn.Module):
            def __init__(self):
                super().__init__()
                # un jeton par variable : projection scalaire -> emb, plus un biais par variable
                self.proj = nn.Parameter(torch.randn(d, emb) * 0.02)
                self.biais = nn.Parameter(torch.zeros(d, emb))
                self.cls = nn.Parameter(torch.randn(1, 1, emb) * 0.02)
                couche = nn.TransformerEncoderLayer(emb, tetes, emb * 2, dropout=0.1,
                                                    batch_first=True, activation="gelu")
                self.enc = nn.TransformerEncoder(couche, couches)
                self.tete = nn.Sequential(nn.LayerNorm(emb), nn.Linear(emb, 1))

            def forward(self, x):
                # x : (n, d) -> jetons (n, d, emb)
                jetons = x.unsqueeze(-1) * self.proj + self.biais
                cls = self.cls.expand(x.shape[0], -1, -1)
                h = self.enc(torch.cat([cls, jetons], dim=1))
                return self.tete(h[:, 0])

        return Net()


NOMS_DL = ["MLP profond (PyTorch)", "CNN 1D (PyTorch)", "FT-Transformer (PyTorch)"]


def creer_dl(nom):
    return {
        "MLP profond (PyTorch)": lambda: MLPProfond(),
        "CNN 1D (PyTorch)": lambda: CNN1D(),
        "FT-Transformer (PyTorch)": lambda: FTTransformer(),
    }[nom]()
