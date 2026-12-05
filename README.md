# Guia de Análise Forense em Logs Linux (`auth.log` e `wtmp`)

Roteiro prático para investigação de intrusões via SSH, rastreamento de sessões e detecção de persistência em sistemas Linux (baseado no laboratório **Brutus**).

---

## 1. Onde Buscar Evidências

| Artefato | Caminho Padrão | Formato | O que registra |
| :--- | :--- | :--- | :--- |
| **`auth.log`** | `/var/log/auth.log` | Texto | Tentativas de login SSH, uso de `sudo`, criação/alteração de contas (`useradd`, `usermod`) e sessões PAM/systemd. |
| **`wtmp`** | `/var/log/wtmp` | Binário | Histórico de sessões de terminal (`pts`), logins (`USER`), logouts (`DEAD`), reboots (`BOOT_TIME`) e shutdowns (`RUN_LVL`). |
| **`btmp`** | `/var/log/btmp` | Binário | Tentativas de login que falharam (força bruta). |
| **`/etc/passwd` e `/etc/shadow`** | `/etc/` | Texto | Contas locais existentes (`passwd`) e hashes de senhas (`shadow`). |

---

## 2. Comandos Essenciais de Investigação

### Leitura de arquivos binários (`wtmp`)
```bash
# Exibir histórico legível de logins e sessões
last -f wtmp

# Extrair campos brutos (PID, microssegundos, registros DEAD) com script Python
python3 utmp.py wtmp

# Isolar ações de um IP suspeito
grep "65.2.161.68" auth.log

# Listar apenas logins bem-sucedidos
grep "Accepted " auth.log

# Descobrir contas novas criadas sem saber o nome
grep -E "useradd|new user" auth.log

# Identificar usuários adicionados a grupos privilegiados (sudo/wheel)
grep -E "usermod|gpasswd" auth.log

# Listar números sequenciais de sessão atribuídos pelo systemd-logind
grep "New session" auth.log

# Rastrear o ciclo de vida completo de uma sessão específica pelo PID do sshd
grep "<PID>" auth.log

Regras de Leitura e Correlação
Fuso Horário (UTC vs. Local): O auth.log geralmente registra em UTC, enquanto parsers do wtmp (last, utmp.py) convertem a saída para o fuso local da máquina do analista. Sempre normalize para UTC antes de cruzar eventos.

Autenticação vs. Sessão Interativa:

Força bruta automatizada: Gera Accepted password seguido imediatamente de session closed no auth.log no mesmo segundo, sem abrir terminal no wtmp.

Acesso manual: Abre uma sessão interativa (USER em pts/X) no wtmp cerca de 1 segundo após o Accepted password.

Ciclo de Vida no wtmp: USER indica abertura de sessão remota (pts/X); DEAD indica encerramento (o Linux limpa o usuário e o IP na linha DEAD, mantendo apenas o terminal e o horário).

4. Mapeamento MITRE ATT&CK
T1110 — Brute Force: Quebra de credenciais SSH por tentativas automatizadas.

T1136.001 — Create Account: Local Account: Criação de conta local (useradd) para manter persistência no servidor.

T1003.008 — OS Credential Dumping: /etc/passwd and /etc/shadow: Leitura de hashes de senha após escalada de privilégios via sudo.