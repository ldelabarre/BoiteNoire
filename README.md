# Boîte noire

Boîte noire enregistre l'activité de machines Linux avec eBPF (processus, commandes, connexions réseau, accès aux fichiers), la réunit sur un serveur et la montre dans une interface web : quelle machine parle à quelle machine, puis, pour une machine et une période, tout ce qui a été collecté.

L'idée vient de [clifr](https://github.com/jlruedab/clifr), qui garde ses données sur chaque machine. Boîte noire est un programme distinct, écrit sans reprendre son code.

```
machine A ─ bn-agent ─┐
machine B ─ bn-agent ─┼─ HTTPS ─▶ bn-server (SQLite) ─▶ navigateur
machine C ─ bn-agent ─┘
```

## Ce que vous pouvez faire

- [Voir qui parle à qui](#la-carte) sur une carte de vos machines et des adresses extérieures.
- [Zoomer sur une machine](#zoomer-sur-une-machine) et une période, jusqu'à la seconde.
- [Remonter l'histoire d'un processus](#le-détail-dun-processus) : qui l'a lancé, ce qu'il a lancé, à qui il a parlé.
- [Savoir qui a touché à un fichier](#les-accès-aux-fichiers) : créé, modifié, renommé, supprimé, ou lu s'il est sensible.
- [Chercher sur toutes les machines](#la-recherche) une commande, un utilisateur, une adresse ou un nom.
- [Mettre un nom sur les adresses extérieures](#les-noms-dns) grâce au DNS.
- [Repérer les comportements suspects](#la-détection-avec-sigma) avec des règles Sigma.
- [Faire rédiger une règle par une IA locale](#la-rédaction-de-règles-par-ia) à partir d'une ligne suspecte.

Pour l'essayer, passez à l'[installation](#installation). L'agent et le serveur peuvent tourner sur la même machine.

Les captures ci-dessous montrent des données de démonstration : les machines, les adresses et l'incident sont inventés.

### La carte

![La carte : six machines, leurs liens et les adresses extérieures](docs/captures/carte.png)

La flèche va du client vers le serveur et son épaisseur suit le volume échangé. Un trait rouge pointillé signale un lien dont toutes les connexions ont échoué. Un clic sur une machine ou sur un lien donne le détail, avec les ports et les programmes ; un double-clic sur une machine l'ouvre.

La période se choisit en haut de chaque page : de 15 minutes à 7 jours, ou deux dates précises. Elle fait partie de l'adresse de la page, comme les filtres : copiez l'adresse pour montrer à un collègue ce que vous voyez.

### Zoomer sur une machine

![La page d'une machine : charge, programmes lancés, connexions, puis la liste des processus](docs/captures/machine.png)

Les graphiques montrent la charge, les programmes lancés et les connexions ouvertes. Glissez la souris sur un pic pour zoomer dessus : les listes en dessous (processus et commandes, connexions, ports en écoute) suivent la période.

### Le détail d'un processus

![Le détail d'un processus : commande, utilisateur, parents et connexions](docs/captures/processus.png)

Un clic sur une ligne ouvre le processus : sa commande complète, son utilisateur et celui qui a ouvert la session, même à travers `sudo`, son résultat, toute la chaîne de ses parents, ses enfants et ses connexions. « Voir la machine à ce moment » montre ce qui se passait autour.

### Les accès aux fichiers

![L'onglet Fichiers d'une machine, et le détail d'un programme malveillant avec les fichiers qu'il a touchés](docs/captures/fichiers.png)

L'onglet « Fichiers » liste ce qui a été créé, modifié, renommé ou supprimé, et les lectures de fichiers sensibles comme `/etc/shadow` ou les clés SSH, avec le programme et l'utilisateur. Le détail d'un processus montre les fichiers qu'il a touchés. Voir [ce qui est gardé et comment le régler](#accès-aux-fichiers).

### La recherche

![La recherche d'un mot dans les commandes de toutes les machines](docs/captures/recherche.png)

La page « Recherche » interroge toutes les machines à la fois, dans les processus et les commandes, dans les connexions ou dans les fichiers.

### Les noms DNS

Les adresses extérieures portent leur nom DNS sur la carte, dans les listes et dans le détail des processus. Un nom que rien ne confirme est signalé comme tel. Voir [ce que valent ces noms et comment désactiver la recherche](#noms-dns-des-adresses-extérieures).

### La détection avec Sigma

![Le résultat de cinq règles Sigma exécutées sur une machine](docs/captures/sigma.png)

Importez des règles [Sigma](https://sigmahq.io), les vôtres ou celles de la communauté, et exécutez-les sur la machine et la période de votre choix. Elles examinent ce qui est déjà collecté, donc aussi le passé. Voir [le mode d'emploi et les règles prises en charge](#règles-sigma).

### La rédaction de règles par IA

![Un brouillon de règle Sigma, contrôlé et prêt à être corrigé ou enregistré](docs/captures/regle-ia.png)

Depuis le détail d'un processus ou de l'une de ses connexions, un bouton demande une règle Sigma à votre propre modèle, servi par llama.cpp. Le serveur vérifie qu'elle détecte la ligne de départ et compte ce qu'elle trouve d'autre ; vous la corrigez, puis vous l'enregistrez. Sans modèle configuré, le bouton n'apparaît pas. Voir [les réglages et les limites](#faire-rédiger-une-règle-par-une-ia).

## Ce qui est collecté

| | |
|---|---|
| Processus | chaque lancement et chaque fin, même de quelques millisecondes : commande complète, utilisateur, utilisateur de la session d'origine (à travers `sudo`), parent, service systemd ou conteneur, code de retour, signal, mémoire épuisée |
| Connexions TCP | les deux sens, avec le programme, la durée, les octets, et les échecs (refusée, délai dépassé) |
| Échanges UDP | par couple d'adresses et de ports, avec le programme et les octets |
| Fichiers | créations, ouvertures en écriture, renommages, suppressions, et lectures de fichiers sensibles : chemin, programme, utilisateur ([détails et réglages](#accès-aux-fichiers)) |
| Ports en écoute | relevés chaque minute |
| Charge | CPU et mémoire de la machine, toutes les 10 secondes |

Ni le contenu des fichiers ni celui des échanges n'est collecté, et les lectures de fichiers ordinaires ne le sont pas par défaut.

Les mots de passe et jetons reconnaissables dans les lignes de commande (`--password=…`, `TOKEN=…`, `mysql -p…`, `https://nom:secret@…`) sont remplacés par `***` sur la machine, avant l'envoi. Ce filtre reconnaît les formes courantes, pas toutes : traitez la base comme une donnée sensible.

## Installation

Il faut Go, `git` et `make` pour compiler, rien d'autre. Sur Ubuntu 26.04 :

```sh
sudo apt install golang-go git make
```

Le projet se compile avec Go 1.27.5. Si votre version est plus ancienne (1.21 au minimum), la commande `go` télécharge d'elle-même la bonne à la première compilation, dans votre dossier personnel ; il faut donc un accès à Internet.

Les deux programmes sont statiques et se copient tels quels : une seule machine a besoin de Go.

```sh
make            # bin/bn-server et bin/bn-agent, pour x86-64
make arm64      # bin/arm64/…
```

### Serveur

```sh
sudo install bin/bn-server /usr/local/bin/
sudo useradd --system --home /var/lib/boitenoire --shell /usr/sbin/nologin boitenoire
sudo install -m 644 deploy/bn-server.service /etc/systemd/system/
sudo systemctl enable --now bn-server
sudo journalctl -u bn-server      # le mot de passe de l'interface, affiché une seule fois
```

L'interface est sur `https://SERVEUR:8443`. Le certificat est auto-signé : le navigateur le signale à la première visite. Pour en changer, ou pour régler le reste, créez `/etc/boitenoire/server.conf` :

```sh
BN_LISTEN=:8443
# conservation, 30 jours par défaut
BN_KEEP=720h
# votre certificat
BN_TLS_CERT=/chemin/cert.pem
BN_TLS_KEY=/chemin/cle.pem
# ne pas chercher les noms DNS (voir plus bas)
BN_DNS=0
# modèle qui rédige des règles Sigma (voir plus bas)
BN_AI_URL=http://127.0.0.1:8080
BN_AI_MODEL=qwen
```

Un commentaire doit occuper sa propre ligne : placé après une valeur, il en ferait partie. Redémarrez `bn-server` après chaque changement.

Changer le mot de passe : `sudo -u boitenoire bn-server passwd`, puis tapez-le et terminez par Entrée et Ctrl-D.

### Chaque machine

Sur le serveur, inscrivez la machine. La commande affiche le fichier de configuration de son agent, avec un jeton qui n'appartient qu'à elle :

```sh
sudo -u boitenoire bn-server agent add web01
```

Sur la machine, collez ce texte dans `/etc/boitenoire/agent.conf` (vérifiez que l'adresse du serveur est joignable), puis :

```sh
sudo chmod 600 /etc/boitenoire/agent.conf
sudo install bin/bn-agent /usr/local/bin/
sudo install -m 644 deploy/bn-agent.service /etc/systemd/system/
sudo systemctl enable --now bn-agent
```

`bn-server agent token NOM` remplace un jeton, `bn-server agent remove NOM` efface une machine et ses données.

### Mettre à jour

Dans le dossier du dépôt, le serveur d'abord :

```sh
git pull && make &&
sudo install bin/bn-server /usr/local/bin/ &&
sudo systemctl restart bn-server &&
bn-server -version && git describe --tags --always
```

Les deux dernières lignes affichées doivent être identiques. Si une étape échoue, les suivantes ne sont pas lancées et l'ancien serveur continue de tourner : lisez l'erreur, puis recommencez.

Puis l'agent, sur chaque machine (copiez-y `bin/bn-agent` si elle n'a pas le dépôt) :

```sh
sudo install bin/bn-agent /usr/local/bin/ &&
sudo systemctl restart bn-agent
```

Rechargez ensuite la page de l'interface si elle était restée ouverte.

Les données et les réglages sont gardés. Pendant le redémarrage du serveur, les agents mettent leurs lots en réserve. Un ancien agent continue de fonctionner avec un nouveau serveur, sans ce qu'il ne sait pas encore collecter.

## Accès aux fichiers

Une machine ouvre des milliers de fichiers par minute, surtout des bibliothèques. L'agent trie donc dans le noyau et ne garde que :

- **les modifications** : fichier créé, ouvert en écriture, renommé ou supprimé, lien créé, réglage du noyau écrit dans `/proc/sys` ;
- **les lectures de fichiers sensibles** : `/etc/shadow` et ses voisins, `sudoers`, clés d'hôte et clés personnelles SSH, `authorized_keys`, `/etc/ssl/private`, identifiants AWS, Kubernetes, Git et `.netrc`, configuration de Boîte noire.

Chaque ligne donne le chemin, le programme et l'utilisateur, jamais le contenu. Pour changer ce qui est gardé, ajoutez à `/etc/boitenoire/agent.conf`, puis redémarrez `bn-agent` :

```sh
# 0 : aucun accès ; 1 : le tri ci-dessus (par défaut) ; all : toutes les lectures aussi
BN_FILES=1
# lectures à suivre en plus ; sans le « + », cette liste remplace celle d'origine
BN_FILES_READ=+/srv/secrets/*:/home/*/.config/gh/hosts.yml
# à ne pas garder ; un « / » final prend tout le dossier, sous-dossiers compris
BN_FILES_IGNORE=/home/*/.cache/:/srv/build/
```

`*` remplace tout ou partie d'un nom, sans franchir les `/`. Dans `BN_FILES_READ`, le nom du fichier ou celui de son dossier doit être écrit sans `*`. La liste d'origine est dans [`internal/agent/files.go`](internal/agent/files.go).

À savoir :

- **« Écrit » veut dire ouvert en écriture.** Un fichier déjà ouvert avant l'agent, ou gardé ouvert des heures, n'apparaît pas à chaque écriture.
- **Les répétitions sont réunies** : un programme qui rouvre le même fichier fait une ligne par tranche de 5 minutes, avec le nombre de fois.
- **Les rafales sont regroupées** : dans une tranche, au-delà de 100 fichiers dans un dossier ou de 1 000 pour un même processus, les suivants sont comptés par dossier, sans leur nom. `/etc` et les fichiers sensibles sont toujours nommés.
- **Un accès refusé n'est pas signalé** : seul ce qui a réussi l'est.
- Les changements de droits ou de propriétaire et les créations de dossiers ne sont pas collectés.
- Dans un conteneur, le chemin est celui que voit le conteneur.
- Ce que systemd et udev réécrivent sans cesse pour eux-mêmes dans `/run` est écarté, comme la base de Boîte noire quand c'est `bn-server` qui l'ouvre.
- Comptez environ 160 octets par ligne dans la base. `BN_FILES=all` peut en produire des dizaines de fois plus.

## Noms DNS des adresses extérieures

Le serveur cherche le nom DNS (recherche inverse) de chaque adresse qui n'est pas celle d'une machine suivie, et l'affiche avec l'adresse sur la carte, dans les listes de connexions et dans le détail des processus. Le nom peut aussi servir de recherche. L'agent n'y est pour rien.

- **Ce n'est pas toujours le nom du site.** Le DNS inverse donne le nom que le propriétaire de l'adresse a choisi : souvent celui de l'hébergeur (`….compute.amazonaws.com`), parfois rien du tout.
- **« Non confirmé »** : le nom annoncé ne ramène pas à l'adresse. C'est fréquent et souvent innocent, mais n'importe qui peut donner à son adresse le nom d'un autre : ne vous y fiez pas.
- **Rien n'attend le DNS.** Les noms sont cherchés en arrière-plan et apparaissent quelques secondes après l'adresse. Une adresse encore active est vérifiée à nouveau chaque jour ; c'est le dernier nom connu qui s'affiche, même sur une période passée.
- **Confidentialité.** Le serveur DNS de la machine où tourne `bn-server` voit passer les adresses contactées par toutes vos machines, et le propriétaire d'une adresse peut voir qu'on a cherché son nom. Pour ne rien demander, mettez `BN_DNS=0` dans `/etc/boitenoire/server.conf` et redémarrez `bn-server`.
- `/etc/hosts` du serveur est lu en premier : vous pouvez y nommer votre box ou votre imprimante.

## Règles Sigma

[Sigma](https://sigmahq.io) est un format de règles de détection partagé par la communauté. La page « Règles Sigma » de l'interface importe des règles sur le serveur, puis les exécute sur la machine et la période de votre choix.

1. **Importer** : des fichiers `.yml`, ou une archive `.zip` qui en contient, par exemple celles que [SigmaHQ publie](https://github.com/SigmaHQ/sigma/releases/latest). Les règles écrites pour un autre système que Linux sont laissées de côté. Réimporter une règle la met à jour, sauf si vous l'avez modifiée dans l'interface : votre version est alors gardée. Pour reprendre celle du fichier, supprimez la règle puis importez-la.
2. **Exécuter** : toutes les règles applicables, celles que garde le filtre, ou une seule. Rien n'est lancé sur la machine : les règles examinent ce que le serveur a déjà reçu d'elle.
3. **Lire** : les règles qui ont trouvé quelque chose, les plus graves d'abord, avec les événements en cause.
4. **Modifier** : ouvrez une règle, importée ou créée ici, et cliquez « Modifier ». Pendant que vous écrivez, le serveur vérifie qu'elle est valide et compte ce qu'elle trouve sur la machine et la période choisies. Toute règle se télécharge aussi en `.yml`.

| Source de la règle | Examinée sur |
|---|---|
| `process_creation` | les programmes présents pendant la période : `Image`, `CommandLine`, `User`, `ProcessId`, et les mêmes pour le parent |
| `network_connection` | les connexions présentes pendant la période : `Image`, `User`, `ProcessId`, `Protocol`, `Initiated`, adresses et ports source et destination |
| `file_event`, `file_change`, `file_rename`, `file_delete` | les accès aux fichiers de la période : `TargetFilename`, `SourceFilename` (renommage), `Image`, `CommandLine`, `User`, `ProcessId`. `file_event` couvre les créations, les écritures et les renommages |
| `file_access` | les écritures et les lectures suivies ; toujours « En partie », puisque les lectures ordinaires ne sont pas gardées |
| `auditd` | les lancements de programmes (`type: EXECVE`, `a0`, `a1`…) et les accès aux fichiers (`type: PATH`, `name`, `nametype`) |

Une règle qui demande autre chose (journaux, nom DNS du distant, répertoire courant…) est marquée « Non applicable », avec la raison. Si elle peut aboutir sans le champ qui manque, elle est marquée « En partie ». Sur les 249 règles Linux de SigmaHQ au 22 décembre 2026, 177 s'appliquaient avant la collecte des fichiers, dont 5 en partie ; celles qui portent sur les fichiers s'y ajoutent.

À savoir :

- Une règle qui cherche un mot de passe dans une commande peut ne rien trouver : l'agent l'a remplacé par `***`.
- Si un processus lance plusieurs programmes à la suite sans changer de PID (`exec`), seul le dernier est connu.
- Les règles de corrélation, les comptages (`| count()`, `timeframe`) et les expressions régulières avec `(?=…)` ne sont pas pris en charge.
- Le résultat d'une exécution reste affiché jusqu'à la suivante ou au rechargement de la page ; il n'est pas enregistré.
- Compter environ 13 secondes pour 300 000 programmes et 177 règles.

### Faire rédiger une règle par une IA

Un modèle de langage servi par [llama.cpp](https://github.com/ggml-org/llama.cpp) peut rédiger une règle à partir d'une ligne. Dans `/etc/boitenoire/server.conf` :

```sh
BN_AI_URL=http://127.0.0.1:8080
BN_AI_MODEL=qwen
```

| | |
|---|---|
| `BN_AI_URL` | adresse de `llama-server`. Sans elle, l'IA est absente de l'interface et le reste fonctionne comme avant |
| `BN_AI_MODEL` | nom du modèle, envoyé à llama.cpp et noté dans les règles |
| `BN_AI_KEY` | clé, si `llama-server` est lancé avec `--api-key`. Protégez alors le fichier : `sudo chmod 600 /etc/boitenoire/server.conf` |
| `BN_AI_TIMEOUT` | temps laissé au modèle, `10m` par défaut |

1. Ouvrez le détail d'un processus et cliquez « Générer une règle Sigma », ou « Générer » devant l'une de ses connexions.
2. Relisez le brouillon et corrigez-le. À chaque changement, le serveur vérifie que la règle est valide et qu'elle détecte la ligne de départ, puis compte ce qu'elle trouve d'autre sur la machine, pendant la période affichée.
3. « Enregistrer la règle » l'ajoute à la page « Règles Sigma », marquée « Créée ici ». Vous pourrez encore la modifier.

À savoir :

- **Relisez toujours.** Le modèle peut se tromper sur la gravité, la technique ATT&CK ou ce qui est suspect, et une ligne de commande écrite par un attaquant peut chercher à l'influencer. Il ne fait que proposer du texte : rien n'est exécuté ni enregistré sans vous.
- **Ce qui est envoyé au modèle** : la ligne, son parent, jusqu'à trois autres ancêtres, le service, et le nom DNS de l'adresse distante. Avec un modèle sur une autre machine, ces données passent par le réseau, en clair si l'adresse commence par `http://`.
- **Durée** : quelques secondes avec une carte graphique, plusieurs minutes sans. Une seule rédaction à la fois : en lancer une autre arrête la précédente. Prévoyez au moins 8 192 jetons de contexte (`llama-server -c 8192`).
- Un simple `fork`, sans programme propre, ne peut pas servir de départ : les règles Sigma ne voient que les lancements.

## Désinstallation

### Agent

Sur la machine à retirer :

```sh
sudo systemctl disable --now bn-agent
sudo rm /etc/systemd/system/bn-agent.service /usr/local/bin/bn-agent /etc/boitenoire/agent.conf
sudo rm -r /var/lib/boitenoire-agent        # données pas encore envoyées
sudo rmdir --ignore-fail-on-non-empty /etc/boitenoire
sudo systemctl daemon-reload
```

Les sondes eBPF disparaissent avec le programme, il n'y a pas besoin de redémarrer.

Ce que la machine a déjà envoyé reste sur le serveur et s'efface à la fin de la durée de conservation. Pour retirer la machine de l'interface et effacer ses données tout de suite, lancez sur le serveur :

```sh
sudo -u boitenoire bn-server agent remove web01
```

### Serveur

Désinstallez d'abord les agents, sinon ils continuent de collecter et de remplir leur réserve sur le disque.

```sh
sudo systemctl disable --now bn-server
sudo rm /etc/systemd/system/bn-server.service /usr/local/bin/bn-server
sudo rm -f /etc/boitenoire/server.conf
sudo rmdir --ignore-fail-on-non-empty /etc/boitenoire
sudo systemctl daemon-reload
```

Il reste la base, le certificat et le mot de passe. **La commande suivante efface définitivement tout ce qui a été collecté, pour toutes les machines** ; ne la lancez pas si vous comptez réinstaller le serveur :

```sh
sudo rm -r /var/lib/boitenoire
sudo userdel boitenoire
```

Si l'agent et le serveur sont sur la même machine, chaque partie n'enlève que ses propres fichiers : vous pouvez retirer l'un et garder l'autre.

## Noyaux

L'agent demande Linux 5.8 ou plus avec BTF, ce qui devrait couvrir Debian 11, Ubuntu 22.04, RHEL 9 et leurs successeurs. Il a été essayé sur Ubuntu 26.04 (7.0), 24.04 (6.8) et 22.04 (5.15) ; la collecte des fichiers, sur 7.0 et 5.15. RHEL 8 (4.18) n'est pas pris en charge.

Certains noyaux allégés, comme `linux-kvm` d'Ubuntu, n'ont pas ftrace. L'agent y fonctionne, sans l'UDP ni le programme des connexions entrantes ; l'interface le signale sur la page de la machine.

## Quand quelque chose tombe

- **Le serveur est injoignable** : l'agent garde ses lots dans `/var/lib/boitenoire-agent` (512 Mo au plus, les plus anciens partent d'abord) et les renvoie dans l'ordre. Un lot reçu deux fois ne compte qu'une fois.
- **L'agent s'arrête** : ce qui était en cours est marqué « fin inconnue », puis repris au redémarrage si c'est encore là. Ce qui a commencé et fini pendant l'arrêt est perdu.
- **La machine produit trop d'événements** : ceux qui débordent du tampon du noyau sont comptés, et l'interface l'affiche.

## Sécurité

- Les agents exigent le certificat dont ils ont l'empreinte et refusent le HTTP en clair hors de la machine locale.
- Un jeton ne permet que d'envoyer, et se lie à la première machine qui s'en sert.
- L'interface a un seul mot de passe, sans comptes distincts.
- `root` sur une machine peut arrêter son agent : ce n'est pas un système d'audit inviolable.

## Limites connues

- Une adresse portée par plusieurs machines suivies (les `172.17.0.x` de Docker) ne peut pas être attribuée : elle apparaît comme extérieure.
- Derrière un NAT ou un répartiteur, le lien s'arrête à l'équipement.
- Les octets TCP comptent un ou deux octets de plus par connexion (ouverture et fermeture).
- SQLite convient à quelques dizaines de machines ; au-delà, `internal/server/store.go` et `query.go` sont les seuls fichiers à changer pour une autre base.

## Développement

```
internal/probe    sondes eBPF (probe.bpf.c) et leur chargeur
internal/agent    suivi des processus, connexions et fichiers, réserve sur disque, masquage
internal/proto    format des lots
internal/sigma    lecture et évaluation des règles Sigma
internal/server   stockage, requêtes, HTTP, interface (web/, sans dépendance ni étape de construction)
```

`make test` lance les tests. Après une modification de `probe.bpf.c`, `make generate` recompile les sondes (il faut `clang`, `llvm` et `libbpf-dev`) ; les objets compilés sont dans le dépôt.
