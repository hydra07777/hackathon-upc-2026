"""Le monde simule : AD factice, application bancaire, poste, snapshots.

Tout est en SQLite, en local, dans un repertoire de donnees. Aucun composant
de ce paquet n'ouvre de connexion reseau.

Regle de separation : ce module ne contient AUCUNE logique d'agent. Les agents
n'y accedent qu'en lecture, via `WorldView`.
"""
