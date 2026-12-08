# Estudo de Caso: Análise Forense de Invasão SSH (Brutus)

**Analista:** Pedro Ezequiel Freire de Lima  
**Arquivos Analisados:** `auth.log` e `wtmp` (via `utmp.py`)  

---

## 1. Resumo do Ocorrido
Em **06/03/2024**, o servidor Linux (`ip-172-31-35-28`) sofreu um ataque de força bruta via SSH vindo do IP **`65.2.161.68`**. O atacante descobriu a senha do usuário **`root`**, acessou o terminal, criou uma nova conta chamada **`cyberjunkie`** com permissão de administrador (`sudo`) e baixou um script para manter acesso ao servidor.

---

## 2. Linha do Tempo do Ataque (UTC)

* **`06:31:40`** — O script de força bruta acerta a senha do `root` (`Sessão 34`), mas fecha a conexão no mesmo segundo.
* **`06:32:44` / `06:32:45`** — O atacante entra manualmente como `root` (`Sessão 37`) e abre o terminal `pts/1` (registrado no `wtmp`).
* **`06:34:18` a `06:35:15`** — Cria o usuário **`cyberjunkie`** (`useradd`), define uma senha (`passwd`) e o adiciona ao grupo **`sudo`** (`usermod`).
* **`06:37:24`** — Encerra a sessão inicial como `root`.
* **`06:37:34` / `06:37:35`** — Faz um novo login manual usando a conta **`cyberjunkie`** (`Sessão 49`, terminal `pts/1`).
* **`06:37:57`** — Usa `sudo` para ler o arquivo de senhas `/etc/shadow`.
* **`06:39:38`** — Baixa o script de persistência `linper.sh` usando `curl`.

---

## 3. Evidências Principais (IoCs)
* **IP do Atacante:** `65.2.161.68`
* **Conta Comprometida:** `root` (Sessões `34` e `37`)
* **Conta Criada:** `cyberjunkie` (Sessão `49`, grupo `sudo`)
* **Arquivo Baixado:** `https://raw.githubusercontent.com/montysecurity/linper/main/linper.sh`
* **Técnica MITRE ATT&CK:** `T1136.001` (*Create Account: Local Account*)

---

## 4. Como Corrigir (Mitigação)
1. Bloquear o IP `65.2.161.68` no firewall.
2. Remover o usuário `cyberjunkie` (`userdel -r cyberjunkie`) e trocar as senhas do servidor.
3. Desativar o login direto do `root` e o acesso SSH por senha (exigindo apenas chaves SSH).
