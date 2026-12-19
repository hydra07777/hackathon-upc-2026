Tous les chiffres sont mesurés. Voici ton scénario.

Avant de commencer

L'interface tourne : http://localhost:8502. Ouvre-la en plein écran. Ne touche pas au code pendant la démo.

Deux choses à dire d'entrée, sinon le jury les trouvera :

- « Tout est simulé, confiné en local. Les montants sont fictifs. »
- « Le temps est accéléré : 1 seconde d'écran = 1 minute simulée. »

Minute 0-1 — le problème

À dire : « Une banque ne peut pas s'arrêter. Aujourd'hui, quand un employé est infecté, l'attaquant monte en privilèges dans l'Active Directory, atteint l'application bancaire et la détruit. On le découvre au matin. Entre-temps : 11 heures d'indisponibilité, 3 600 transactions perdues, 134 800 dollars. »

À montrer : onglet ⚖️ Avec / sans agents → clique « Lancer les deux exécutions ».

Tu vois deux colonnes. À gauche, personne ne regarde : 0 détection, aucune reprise. À droite, 7 détections, 8 actions, service rétabli.

Chiffre à retenir : 134 800 $ → 14 200 $. 89 % évités.

Minute 1-2 — l'agent enquête

À dire : « Ce qui nous distingue d'un script, c'est qu'un agent vérifie avant de conclure. »

À montrer : onglet 🤖 Agents → clique sur donnees → onglet 🔍 Enquêtes.

Tu vois les 4 questions qu'il a posées au monde : ticket de changement ? compte standard avant ? sessions actives ? groupe à droits admin ?

À dire : « 3 réponses suspectes sur 4, donc alerte. Mais attention : si un administrateur a un ticket valide, la réponse est différente. »

C'est le droit de veto — un ticket innocenté l'opération même si tout le reste paraît suspect. Tu le dis : « sans ce veto, l'agent alerterait sur toutes les opérations d'administration normales. Il serait inutilisable. »

Minute 2-3 — le LLM ne décide de rien

À montrer : dans la même carte, descends sur « AVIS DU MODÈLE (CONSULTATIF) ».

MiniMax-M4 a écrit : « l'absence de ticket et la promotion d'un compte standard vers Domain Admins indiquent une escalade ».

À dire : « Le modèle a raison. Mais il ne décide de rien — c'est écrit : effet : aucun. Il lit les preuves, il donne son avis, et le code déterministe décide. »

Si on te demande pourquoi : « Parce qu'un modèle qui exécute des actions est une surface d'injection de prompt. Les logs d'attaque deviennent des instructions. »

Déplie « Voir le prompt envoyé » si on veut creuser.

Minute 3-4 — l'attaque en direct

À montrer : onglet 🎯 Incidents → clique « ▶️ » étape par étape.

Tu observes le score monter : 22 → 28 → 28 → 62.

À dire : « Le score reste bas jusqu'à l'étape 4. Chaque signal isolé est faible — un changement de groupe peut être légitime. C'est la corrélation par l'orchestrateur qui fait monter le score. »

À l'étape 4, trois mesures partent automatiquement : compte désactivé, application en lecture seule, poste isolé. C'est réversible, donc ça n'attend personne.

Puis l'onglet 🚨 Alertes : « Chaque alerte dit où, qui, et ce que le système fait. Sans ça, une détection ne sert à rien. »

Minute 5 — la reprise

À dire : « L'AD est compromis, donc toute la zone interne est suspecte. On ne restaure pas dans une zone qu'on ne contrôle plus. »

À montrer : continue les étapes. Deux approbations humaines apparaissent : restauration + bascule, puis rattrapage.

À dire : « La bascule est irréversible, donc elle attend un humain. Et l'ordre est imposé : impossible de basculer avant d'avoir tourné les secrets — sinon l'attaquant détruit aussi la réplique. »

Clique « ✅ Approuver ». Le trafic part sur la réplique : 40 comptes sur 40 servis, alors que la base primaire est détruite.

Minute 6 — le durcissement

À montrer : onglet ⚖️ → « 2️⃣ Durcir » puis « 3️⃣ Rejouer ».

À dire : « Le durcissement n'est pas écrit à l'avance. L'orchestrateur cherche dans sa propre trace le premier signal qui existait sans déclencher d'action. »

Rejoue : l'attaque est bloquée à l'étape 3, 40/40 comptes intacts, aucune bascule nécessaire.

Minute 7 — deux choses qui prouvent que ce n'est pas du théâtre

Premier point — lance un second incident (« Second poste infecté ») pendant que le premier existe. Les deux postes finissent isolés. Dans l'onglet Agents, « Actions sans effet » en liste 2 :

INC-02 set_readonly -> AUCUN EFFET : déjà à l'état READONLY

À dire : « Un agent qui a déjà traité un cas ne réapplique rien. C'est de l'idempotence. »

Second point — le faux positif : un admin légitime avec ticket → 0 signal.

Les trois questions qu'on te posera

« C'est vraiment un réseau ? »
Réponds non. « Mono-processus, cloisonnement logique par canal signé HMAC. Les principes sont réels — sens unique, liste blanche, ajout seul — la topologie ne l'est pas. »

« Pourquoi pas un LLM pour détecter ? »
« Un LLM dans le chemin d'action ouvre l'injection de prompt. Nos règles sont déterministes ; le LLM explique et propose. »

« Comment je sais que la réplique n'est pas compromise aussi ? »
« Parce qu'elle est hors du réseau interne, et que les snapshots y sont poussés en ajout seul — l'interne ne peut ni les modifier ni les supprimer. Et on bascule seulement après la rotation des secrets. »

Deux chiffres à ne pas confondre

39/40 comptes = état de la base primaire, détruite dans les deux cas.
40/40 comptes = ce que le service rend, parce que la réplique a été restaurée depuis un snapshot sain.

C'est le second qui compte pour une banque. Si le jury voit les deux, dis-le.

Si ça casse en direct

- Page figée : recharge (F5). Streamlit ne recharge pas les modules Python, mais un simple F5 suffit pour un état corrompu.
- Clé API qui tombe : la couche bascule sur le rendu déterministe, la démo continue.
- Serveur mort : .venv/Scripts/python.exe -m streamlit run ui/app2.py --server.port 8502

Les 29 tests sont verts. Tu peux les lancer devant le jury si on te demande des preuves : .venv/Scripts/python.exe -m pytest -q.
