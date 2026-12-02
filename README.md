# 420-E05-UC-TP4
# TP 4 – Du CSPM au CWPP : protéger un stockage infonuagique

* **Cours :** 420-E05-UC – Veille technologique en cybersécurité  
* **Évaluation :** Travail individuel – Microsoft Azure  
* **Date de réalisation :** 1er décembre 2026  

---

## Résumé du laboratoire

Le laboratoire consistait à protéger un compte de stockage Azure recevant des fichiers de fournisseurs, à tester la détection avec le fichier EICAR, à examiner une alerte Defender, puis à supprimer les ressources créées.

| Élément | Résultat observé |
| :--- | :--- |
| **Groupe de ressources** | `rg-cwpp-pp` – Canada Central |
| **Compte de stockage** | `cwpppp` – Standard, LRS |
| **Conteneur** | `depot-fournisseurs` – privé |
| **Protection** | Defender for Storage activé sur le compte seulement |
| **Analyse au chargement** | Activée ; limite configurée à 1 Go par API REST |
| **Test EICAR** | Détecté comme `Malicious` |
| **Délai mesuré** | Environ 5 secondes entre le téléversement et le résultat d’analyse |
| **Nettoyage** | Groupe `rg-cwpp-pp` supprimé ; `az group exists` a retourné `false` |

---

## Partie A – Mettre en place la protection

### Q1 – Paramètres de Defender for Storage

Defender for Storage a été activé sur le compte de stockage `cwpppp` seulement. L’analyse des programmes malveillants au chargement (*on-upload*) a été activée avec une limite mensuelle de 1 Go.

Pendant la configuration, le fournisseur de ressources `Microsoft.EventGrid` n’était pas enregistré dans l’abonnement. Il a été enregistré avec la commande `az provider register --namespace Microsoft.EventGrid`. Le portail imposait un minimum de 10 Go pour la limite, alors que le laboratoire demandait 1 Go. La valeur de 1 Go a donc été configurée par l’API REST et vérifiée dans la réponse : `capGBPerMonth = 1` et `isEnabled = true`.

<img width="900" height="460" alt="Pasted image 20261201200839" src="https://github.com/user-attachments/assets/fff4dd20-8448-443b-8418-97e30bd6dd92" />


### Q2 – Choix de la portée de protection

Dans ce laboratoire, j’ai choisi de protéger un seul compte de stockage plutôt que tout l’abonnement afin de cibler précisément la ressource qui reçoit les fichiers externes des fournisseurs, ce qui représente le principal point d'entrée à risque. Cette approche permet de maîtriser strictement les coûts et de simplifier la configuration.

Pour une vraie PME de 25 employés, je recommande de commencer par protéger uniquement les comptes de stockage qui hébergent des données sensibles ou qui reçoivent des fichiers de partenaires externes. Activer Defender sur l'ensemble de l’abonnement offrirait une couverture globale et automatique pour les nouveaux comptes, mais cela augmenterait inutilement les dépenses en protégeant des ressources à faible risque. Une approche ciblée est donc préférable pour un budget restreint, à condition de maintenir un inventaire rigoureux des comptes.

---

## Partie B – Simuler une menace et détecter l’alerte

### Q3 – Résultats des analyses

* **Fichier infecté (`facture-fournisseur.txt`) :** Contenait le fichier de test antivirus EICAR. Defender a ajouté la balise d’index `Malware Scanning scan result = Malicious`. L’heure d’analyse indiquée était le 1er décembre 2026 à 23:35:38 UTC.
* **Fichier sain (`facture-saine.txt`) :** Résultat non consigné/non vérifié dans les éléments conservés lors du laboratoire (absence de preuve visuelle pour confirmer la balise).

<img width="900" height="497" alt="Pasted image 20261201200910" src="https://github.com/user-attachments/assets/bc6706a3-f482-4753-9c2d-1faf2ea3c9fd" />
<img width="900" height="497" alt="Pasted image 20261201200910" src="https://github.com/user-attachments/assets/b606debb-2332-4c37-94ca-4bd943990b24" />
<img width="900" height="419" alt="Pasted image 20261201200851" src="https://github.com/user-attachments/assets/051ffa52-d59e-4efb-aab6-5a7824c39a13" />


### Q4 – Détails de l’alerte Defender

| Élément | Résultat |
| :--- | :--- |
| **Titre de l'alerte** | Malicious blob uploaded to storage account |
| **Gravité** | Élevée (High) |
| **Ressource touchée** | Compte de stockage `cwpppp` |
| **Heure de détection** | 2026-12-01 23:35:38 UTC (18 h 35, heure locale UTC-5) |
| **Tactique MITRE ATT&CK** | Mouvement latéral (Lateral Movement) |
| **Type de détection** | `Storage.Blob_AM.MalwareFound` – `Virus:DOS/EICAR_Test_File` |

**Actions recommandées par Defender :** Examiner les journaux autour de l’alerte, isoler ou supprimer le blob infecté et soumettre le fichier à Microsoft s’il s’agit d’un faux positif. Defender recommandait aussi de retracer l’origine du téléversement, de vérifier les identifiants utilisés, de bloquer l’entité compromise et de faire la rotation des clés du compte. Enfin, trois améliorations de sécurité étaient suggérées : revoir l’accès par clé partagée, restreindre l’accès réseau et utiliser Private Link.

### Q5 – Délai entre le téléversement et l’analyse

Le fichier EICAR a été téléversé le 1er décembre 2026 à 23:35:33 UTC. Le résultat d’analyse et l’alerte ont été observés à 23:35:38 UTC, soit environ **cinq secondes** après le téléversement. *(Note : le champ « Blob upload time » de l’alerte indiquait 22:45:17 UTC, correspondant à la création initiale du blob avant son remplacement avec `--overwrite`).*

Pour une PME, un délai d’environ cinq secondes est très rapide et permet une réaction presque immédiate. Il reste toutefois un court intervalle pendant lequel un autre système pourrait potentiellement accéder au fichier avant qu’une personne ou une automatisation intervienne. Il est donc préférable de combiner l’analyse avec des notifications et une action automatique de mise en quarantaine ou de suppression.

### Q6 – Réaction après la détection

Dans une entreprise réelle, face à la détection d’un fichier malveillant dans le stockage, je réaliserais les deux actions complémentaires suivantes :
1. **Du côté du fournisseur :** Informer rapidement le partenaire externe que son poste de travail ou son processus d’envoi a potentiellement été compromis. Il est nécessaire de lui demander d'analyser son système, de vérifier l'intégrité de ses fichiers, de s'assurer qu'aucun autre élément suspect n'a été transmis et de renouveler les clés ou accès compromis.
2. **Du côté de l’automatisation :** Configurer une règle de réponse automatisée (via Azure Event Grid et Azure Functions ou Logic Apps) pour isoler instantanément, mettre en quarantaine ou supprimer le blob infecté dès sa détection, tout en envoyant une notification d'alerte immédiate au technicien informatique.

*(Pendant le laboratoire, le fichier EICAR a été supprimé et l’alerte a été passée au statut « Résolu »).*

---

## Partie C – Faire la veille

### Q7 – Technique MITRE ATT&CK

La technique correspondant le mieux à cette situation est **T1080 – Taint Shared Content** (tactique de mouvement latéral).

* **Explication :** Cette technique décrit le comportement d'un attaquant qui dépose ou modifie du contenu malveillant dans un espace partagé (comme un lecteur réseau ou un stockage infonuagique) en le mélangeant à des fichiers légitimes, dans le but d'infecter d'autres utilisateurs ou systèmes qui y accéderont par la suite.
* **Correspondance avec le scénario :** Elle s'applique directement au laboratoire où un fournisseur dépose un fichier infecté (`facture-fournisseur.txt`) dans un conteneur partagé de la PME, exposant potentiellement les employés ou les applications internes qui viendraient à le télécharger.

### Q8 – Exemple de menace réelle récente

Le Centre canadien pour la cybersécurité a publié l’alerte **AL26-015** le 2 juillet 2026 au sujet de la vulnérabilité critique **CVE-2026-45659** touchant plusieurs versions de Microsoft SharePoint Server (désérialisation de données non fiables permettant l'exécution de code à distance, ajoutée au catalogue KEV de la CISA). Les organisations qui utilisent des versions locales vulnérables de SharePoint Server sont directement visées par cette exploitation active. Defender for Storage n’aurait pas empêché directement cette attaque : son analyse au chargement protège les fichiers déposés dans le stockage Azure Blob, alors que cette vulnérabilité cible l'infrastructure du serveur SharePoint lui-même.

* **Source :** Centre canadien pour la cybersécurité, alerte AL26-015, publiée le 2 juillet 2026 (consultée le 1er décembre 2026).

### Q9 – Limite de la détection par signature

Une limite majeure de la détection par signature est qu’un fichier malveillant très récent (*zero-day*) ou inconnu ne possède pas encore de signature correspondante dans la base de données de l'antivirus, et qu'un attaquant peut obfusquer son code pour contourner l'analyse. De plus, sur le plan technique dans Azure, les blobs chiffrés côté client ne peuvent pas être analysés, car le service ne peut pas déchiffrer leur contenu.

---

## Partie D – Comparer et recommander

### Q10 – Comparaison de Defender for Storage et ClamAV

La solution libre choisie est **ClamAV** (distribuée sous licence GPLv2).

| Critère | Microsoft Defender for Storage | ClamAV |
| :--- | :--- | :--- |
| **Ce qui est protégé** | Fichiers dans les ressources de stockage Azure prises en charge (analyse au chargement sur Azure Blob Storage). | Fichiers transmis au moteur ClamAV sur un serveur où il est installé (pas de protection native d’un compte Azure Blob). |
| **Fonctions de détection** | Analyse des fichiers lors du dépôt ; résultats via balises d’index, alertes Defender, événements Event Grid ou journaux. | Analyse antivirus à la demande (`clamd`/`clamscan`) et base de signatures mise à jour. `ClamOnAcc` surveille les accès sous Linux. |
| **Coût** | Environ 10 $ par compte protégé par mois et 0,15 $ par Go analysé (tarifs observés au laboratoire). | Logiciel libre (GPLv2) sans frais de licence, mais prévoir le coût du serveur, du stockage et du temps d'administration. |
| **Installation et entretien** | Service géré par Microsoft ; activation et configuration directement dans Azure. | Installation et configuration manuelle du moteur et des services ; mise à jour régulière des signatures avec `FreshClam`. |
| **Intégration avec Azure** | Intégration native avec Azure Storage et Microsoft Defender for Cloud. | Aucune intégration native directe avec Azure Blob ; nécessite un script ou un service intermédiaire pour rapatrier les fichiers. |
| **Compétences requises** | Connaissances de base d’Azure, des comptes de stockage, des rôles et du suivi des alertes. | Administration système Linux, installation de services, gestion des signatures, scripts et surveillance du serveur. |

### Q11 – Recommandation

Madame, Monsieur,

Je recommande d’activer Microsoft Defender for Storage sur le compte Azure qui reçoit les fichiers des fournisseurs. Pour une PME de 25 employés avec un seul technicien informatique, cette solution réduit le travail d’administration tout en protégeant un point d’entrée important.

Pendant le laboratoire, le fichier de test EICAR a été analysé environ cinq secondes après son téléversement et a déclenché une alerte de gravité élevée. Les résultats sont visibles dans les balises d’index et dans Microsoft Defender for Cloud. Le service est intégré à Azure : il n’est donc pas nécessaire de maintenir soi-même un serveur antivirus pour cette fonction.

Selon les tarifs affichés dans le portail pendant le laboratoire, le coût était d’environ 10 $ par compte protégé par mois, plus 0,15 $ par Go analysé. Comme les fournisseurs déposent quelques fichiers chaque semaine, le volume devrait rester faible. Le plafond mensuel aide aussi à contrôler les dépenses.

ClamAV est une solution libre qui évite les frais de licence, mais il faut installer et administrer le moteur, maintenir ses signatures à jour et créer un mécanisme pour analyser les fichiers déposés dans Azure. Cela ajoute des tâches à un technicien déjà occupé.

Defender ne remplace toutefois pas l’antivirus des postes et ne détecte pas tous les fichiers dangereux. Je recommande donc de limiter les accès au conteneur, d’activer les alertes et de prévoir une mise en quarantaine ou une suppression rapide des fichiers malveillants.

Cordialement,

---

## Nettoyage – Q12

Le groupe de ressources `rg-cwpp-pp` a été supprimé le 1er décembre 2026. La commande `az group exists --name rg-cwpp-pp` a ensuite retourné `false`. Le journal d’activité du portail indiquait l’opération « Supprimer un groupe de ressources » avec l’état « Réussite ». La suppression a également retiré le compte de stockage, l’attribution de rôle et le System Topic Event Grid associés.

La vérification des plans Defender via l’API REST a confirmé que le plan `StorageAccounts` ainsi que l'ensemble des plans payants étaient désactivés (`Free`), et le portail indiquait `0 $` de coûts engagés.


<img width="900" height="159" alt="Pasted image 20261201200926" src="https://github.com/user-attachments/assets/8e0756f5-2c79-46c2-9d92-ca64f85b30ba" />
<img width="940" height="481" alt="Pasted image 20261201200918" src="https://github.com/user-attachments/assets/3e6f5da3-8452-408f-a050-ab80c10e1a98" />
<img width="900" height="497" alt="Pasted image 20261201200910" src="https://github.com/user-attachments/assets/e4f91d7e-779b-404d-bebf-9303cd259b30" />

---

## Références

*(Toutes les pages Web ci-dessous ont été consultées le 1er décembre 2026).*

* **MITRE ATT&CK** – *T1080, Taint Shared Content* : https://attack.mitre.org/techniques/T1080/
* **Centre canadien pour la cybersécurité** – *Alerte AL26-015, CVE-2026-45659* (publiée le 2 juillet 2026)
* **Microsoft Learn** – *On-upload Malware Scanning in Defender for Storage*
* **Microsoft Learn** – *Introduction to Defender for Storage Malware Scanning*
* **Microsoft Azure** – *Tarification de Microsoft Defender for Cloud*
* **ClamAV Documentation** – *Scanning files (`clamscan` / `clamd`)*
* **ClamAV Documentation** – *Updating signature databases (`FreshClam`)*
* **ClamAV Documentation** – *On-Access Scanning (`ClamOnAcc`)*
* **Cisco Talos** – *Dépôt officiel ClamAV et licence GPLv2*
