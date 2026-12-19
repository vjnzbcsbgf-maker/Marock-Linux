# Perfiles de identidad Marock

Identidades tipo GrapheneOS en lo viable para un live OS: cada identidad
tiene vault cifrada propia (scrypt + ChaCha20 + HMAC), home aislado
`~/Identidades/<nombre>` y perfil Tor Browser separado. GUI: Marock
Identidades; backend agentd `identity_list/create/unlock/delete`
(borrado con confirmación BORRAR y sobrescritura de la vault).
Persistencia solo si la persistencia cifrada ya está desbloqueada;
si no, RAM de sesión.

Límites honestos: no es un usuario OS separado. Todas las identidades
comparten uid amnesia, kernel, daemon Tor y namespace de red; la
separación es de archivos/vault/perfil de navegador. Circuitos Tor
separados solo vía aislamiento del perfil del navegador, no daemon
Tor por identidad. Borrado en flash/overlay es best-effort.

Tor lento en Lenovo: con firewall/agentd muertos por NAMESPACE en
CI26, la GUI Tor no tenía backend y el arranque dependía solo de
ferm upstream. Tras el arreglo, verificar bootstrap en la GUI Tor;
no se debilita anonimato: sin rotación agresiva, sin clearnet,
bridges solo si Mario los configuró en Welcome.
