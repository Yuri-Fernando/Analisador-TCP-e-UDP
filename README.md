# 🔎 Analisador-TCP-e-UDP — monitoramento e análise de conexões de rede no Windows, da pilha TCP/UDP ao processo e serviço responsável

### Python · PowerShell · psutil · WMI (Win32_Service) · Tkinter · pandas · ipwhois · VirusTotal API

![plataforma](https://img.shields.io/badge/plataforma-Windows-4a5563) ![license](https://img.shields.io/badge/license-MIT-4a5563)

## Status

🟢 **Concluído — Projeto de portfólio / Network Monitoring & Cybersecurity**

Ferramenta desenvolvida em Python para **coleta, organização e análise de conexões TCP e UDP ativas no Windows**, utilizando PowerShell para identificar endereços, portas, processos responsáveis e, quando aplicável, os serviços associados a processos `svchost`.

O projeto combina automação de comandos do sistema operacional com processamento estruturado das informações de rede, facilitando a inspeção de conexões e a identificação dos processos relacionados.

O código versionado está no notebook [`Analisador TCP e UDP.ipynb`](Analisador%20TCP%20e%20UDP.ipynb), e a descrição estendida (enriquecimento WHOIS/VirusTotal, relatórios CSV e GUI Tkinter) está em [`# 🔎 Monitoramento de Conexões TCPU.txt`](%23%20%F0%9F%94%8E%20Monitoramento%20de%20Conex%C3%B5es%20TCPU.txt).

---

## Descrição / Contexto

A aplicação foi estruturada inicialmente a partir de comandos PowerShell destinados à coleta de informações de endpoints TCP e UDP.

O objetivo é transformar informações de baixo nível da pilha de rede em uma visão mais organizada, relacionando:

```mermaid
flowchart LR
    n1["Conexão"]
    n2["Endereço / Porta"]
    n3["Processo"]
    n4["Serviço associado"]
    n1 --> n2 --> n3 --> n4
```

Esse fluxo permite analisar quais processos estão associados às conexões de rede ativas e, em casos específicos, identificar os serviços executados por instâncias de `svchost`.

---

## ⚙️ Funcionalidades

* Coleta de conexões TCP ativas;
* Coleta de endpoints UDP;
* Identificação de endereço local;
* Identificação de porta local;
* Identificação de endereço remoto;
* Identificação de porta remota;
* Identificação do Process ID;
* Identificação do nome do processo;
* Identificação do estado das conexões TCP;
* Associação de serviços a processos `svchost`;
* Organização e ordenação dos resultados;
* Integração entre Python e PowerShell.

### Funcionalidades estendidas (notebook e documento descritivo)

O documento descritivo do repositório apresenta o projeto como *Sistema de Monitoramento de Conexões TCP/UDP com Enriquecimento WHOIS e VirusTotal*, desenvolvido em Python com interface gráfica em Tkinter, integrando cibersegurança, análise de processos e geração de relatórios:

1. **Monitoramento de conexões** — varredura em tempo real das conexões TCP e UDP ativas (`psutil`); identificação dos processos e serviços associados (inclusive `svchost.exe`, com extração dos serviços Windows vinculados via PowerShell); coleta de IPs locais e remotos, portas, PID, nome do processo e estado da conexão.
2. **Enriquecimento de dados** — **WHOIS** com a biblioteca `ipwhois` (nome da organização responsável pelo IP remoto, sem API externa) e **VirusTotal** (API pública) para classificar o IP remoto como *malicious*, *suspicious* ou *harmless*.
3. **Relatórios** — geração automática de arquivos `.csv`: todas as conexões identificadas (`connections_<timestamp>.csv`) e relatório de reputação dos IPs (`report_<timestamp>.csv`).
4. **Interface gráfica** — GUI em Tkinter, com visualização em tabelas das conexões e do relatório de IPs e botão para destacar conexões com IPs maliciosos detectados.

Exemplo de saída (colunas dos CSVs):

```csv
LocalAddress,LocalPort,RemoteAddress,RemotePort,ProcessId,ProcessName,Services,State
...
IP,WHOIS,Malicious,Suspicious,Harmless
...
```

---

## 🏗️ Arquitetura

```mermaid
flowchart TB
    subgraph R1["Coleta"]
        direction LR
        stack["Windows Network Stack"] --> ps["PowerShell Commands"]
        ps --> tcp["TCP"] --> pid["Process Info / PID"]
        ps --> udp["UDP"] --> pid
    end
    subgraph R2["Análise"]
        direction LR
        svc["svchost Service Mapping"] --> py["Python Analysis"] --> out["Structured Network Data"]
    end
    R1 --> R2
```

---

## Coleta TCP

O fluxo TCP utiliza `Get-NetTCPConnection` para obter as conexões existentes e relacioná-las aos processos responsáveis.

```powershell
Get-NetTCPConnection | ForEach-Object {
    $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue

    $services = if ($proc -and $proc.ProcessName -eq 'svchost') {
        Get-WmiObject -Class Win32_Service |
            Where-Object { $_.ProcessId -eq $proc.Id } |
            Select-Object -ExpandProperty Name
    }

    [PSCustomObject]@{
        LocalAddress  = $_.LocalAddress
        LocalPort     = $_.LocalPort
        RemoteAddress = $_.RemoteAddress
        RemotePort    = $_.RemotePort
        ProcessId     = $_.OwningProcess
        ProcessName   = if ($proc) { $proc.ProcessName } else { "N/A" }
        Services      = if ($services) {
            $services -join ", "
        } else {
            "Nenhum serviço associado"
        }
        State = $_.State
    }
} |
Sort-Object State, ProcessName |
Format-Table -Property `
    LocalAddress,
    LocalPort,
    RemoteAddress,
    RemotePort,
    ProcessId,
    ProcessName,
    Services,
    State `
    -AutoSize
```

#### Informações coletadas

| Campo           | Descrição                             |
| --------------- | ------------------------------------- |
| `LocalAddress`  | Endereço local                        |
| `LocalPort`     | Porta local                           |
| `RemoteAddress` | Endereço remoto                       |
| `RemotePort`    | Porta remota                          |
| `ProcessId`     | PID do processo responsável           |
| `ProcessName`   | Nome do processo                      |
| `Services`      | Serviços associados, quando aplicável |
| `State`         | Estado da conexão TCP                 |

---

## Coleta UDP

Para endpoints UDP, o projeto utiliza `Get-NetUDPEndpoint`.

```powershell
Get-NetUDPEndpoint | ForEach-Object {
    $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue

    $services = if ($p -and $p.ProcessName -eq 'svchost') {
        Get-WmiObject -Class Win32_Service |
            Where-Object { $_.ProcessId -eq $p.Id } |
            Select-Object -ExpandProperty Name
    }

    [PSCustomObject]@{
        LocalAddress   = $_.LocalAddress
        LocalPort      = $_.LocalPort
        RemoteAddress  = $_.RemoteAddress
        RemotePort     = $_.RemotePort
        ProcessId      = $_.OwningProcess
        ProcessName    = if ($p) {
            $p.ProcessName
        } else {
            "Desconhecido/Finalizado"
        }
        Services = if ($services) {
            $services -join ", "
        } else {
            "Nenhum serviço associado"
        }
    }
} |
Sort-Object LocalPort |
Format-Table -AutoSize
```

#### Informações coletadas

| Campo           | Descrição                          |
| --------------- | ---------------------------------- |
| `LocalAddress`  | Endereço local                     |
| `LocalPort`     | Porta utilizada                    |
| `RemoteAddress` | Endereço remoto, quando disponível |
| `RemotePort`    | Porta remota, quando disponível    |
| `ProcessId`     | PID do processo                    |
| `ProcessName`   | Processo associado                 |
| `Services`      | Serviços associados ao processo    |

---

## Relação entre Processos e Serviços

Um dos pontos principais do projeto é tratar o caso de processos `svchost`.

Como múltiplos serviços do Windows podem compartilhar esse processo, o pipeline consulta `Win32_Service` e relaciona o `ProcessId` dos serviços ao PID identificado na conexão.

```mermaid
flowchart LR
    n1["Network Connection"] --> n2["OwningProcess"] --> n3["Process ID"] --> n4["svchost.exe?"] --> n5["Win32_Service"] --> n6["Associated Services"]
```

Isso adiciona uma camada de contexto à análise das conexões de rede.

---

## 🛠️ Tecnologias

| Categoria | Tecnologia                         |
| --------- | ---------------------------------- |
| Linguagem | Python                             |
| Sistema   | Windows                            |
| Automação | PowerShell                         |
| Rede      | TCP / UDP                          |
| Processos | Windows Process API / PowerShell   |
| Serviços  | Win32_Service / WMI                |
| Segurança | Network Monitoring / Cybersecurity |
| Enriquecimento | ipwhois · VirusTotal API · requests |
| Interface / Dados | Tkinter · pandas · tabulate · psutil |

---

## ▶️ Como rodar localmente

### Requisitos

* Windows;
* Python;
* PowerShell;
* Permissões adequadas para consulta dos processos e serviços do sistema;
* Para o notebook completo (documento descritivo): Python 3.8+ e as bibliotecas `psutil`, `requests`, `pandas`, `ipwhois`, `tkinter` (o notebook também importa `tabulate`);
* Chave própria da API do VirusTotal, configurada na variável `VT_API_KEY` do notebook.

---

### Execução

Clone o repositório:

```bash
git clone https://github.com/Yuri-Fernando/Analisador-TCP-e-UDP.git
cd Analisador-TCP-e-UDP
```

Não há `requirements.txt` versionado; instale as dependências diretamente:

```bash
pip install psutil requests pandas ipwhois tabulate
```

Abra [`Analisador TCP e UDP.ipynb`](Analisador%20TCP%20e%20UDP.ipynb) no Jupyter e execute a célula desejada: *Get TCP and UDP*, *Verificação Whois e Virustotal (psutil)*, *Verificação Whois e Virustotal (total)* ou *Codigo Completo*. Os comandos PowerShell das seções de coleta também podem ser executados diretamente num terminal PowerShell. Comandos não reexecutados nesta revisão de documentação.

> Alguns comandos PowerShell podem exigir execução com permissões elevadas dependendo das informações consultadas no sistema.

---

## 📁 Estrutura do repositório

```text
Analisador-TCP-e-UDP/
├── Analisador TCP e UDP.ipynb  # TCP/UDP, WHOIS, VirusTotal, CSV, Tkinter
├──                             # 🔎 Monitoramento de Conexões TCPU.txt  # descrição estendida
└── LICENSE · README.md
```

Não versionado: chave da API do VirusTotal (lida de variável de ambiente), CSVs exportados com as conexões da máquina e qualquer saída que identifique o host analisado.

A separação em `src/` (tcp, udp, processes, services) e `scripts/` PowerShell é a organização-alvo prevista no [Roadmap](#️-roadmap); ainda não foi aplicada.

---

## O que este projeto demonstra

* Monitoramento de conexões de rede;
* TCP/IP e UDP;
* Automação com Python;
* Automação com PowerShell;
* Processamento de informações do sistema operacional;
* Identificação de processos associados a conexões;
* Análise de serviços Windows;
* Integração Python + PowerShell;
* Network Monitoring;
* Fundamentos de Cybersecurity;
* Investigação de conexões e processos;
* Coleta estruturada de informações de rede.

---

## 🚀 Aplicações

A ferramenta pode servir como base para:

* Auditoria de conexões locais;
* Monitoramento de processos com acesso à rede;
* Investigação inicial de conexões;
* Troubleshooting de aplicações;
* Estudos de segurança de rede;
* Automação de tarefas administrativas;
* Análise de comportamento de processos.

> O projeto é destinado a análise e monitoramento de sistemas sob controle ou autorização do usuário.

---

## ⚠️ Limitações

* A coleta depende dos recursos disponíveis no Windows;
* Algumas informações podem não estar disponíveis para processos encerrados;
* A associação de serviços é especialmente relevante para processos `svchost`;
* O projeto não constitui, por si só, um IDS/IPS ou ferramenta completa de análise de tráfego;
* A saída representa o estado observado durante a coleta e pode mudar continuamente conforme os processos e conexões do sistema.

Limitações registradas no documento descritivo:

1. **Limite da API VirusTotal (Free Tier)** — a chave gratuita permite apenas 500 requisições por dia e 4 requisições por minuto. Excedido esse limite, o serviço retorna status 429 (Too Many Requests) e nenhum dado útil é retornado, o que afeta diretamente a acurácia da análise. O código trata esse erro e ainda assim gera o relatório com os IPs, mas os campos `Malicious`, `Suspicious` e `Harmless` ficam zerados.
2. **Restrições de WHOIS** — o WHOIS é feito localmente com `ipwhois`, sem API externa; endereços como `127.0.0.1` ou privados (RFC 1918) não retornam dados válidos e são tratados adequadamente.
3. **IPv6 parcialmente suportado** — a análise WHOIS e VirusTotal é feita para IPv4 e IPv6, mas o suporte e a resposta para endereços IPv6 podem variar dependendo do IP.

---

## 🗺️ Roadmap

**F0 — Coleta TCP/UDP com processos e serviços** ✅ Concluída — `Get-NetTCPConnection`/`Get-NetUDPEndpoint`, `psutil` e mapeamento de `svchost` via `Win32_Service`.

**F1 — Enriquecimento e relatórios** 🟡 Parcial — WHOIS, VirusTotal, CSV e GUI Tkinter existem no notebook; exportação JSON e enriquecimento automático contínuo não.

**F2 — Melhorias futuras** ⏳ Planejada — itens abaixo.

### 🔮 Melhorias Futuras

Lista original de melhorias (os itens de GUI, exportação CSV e WHOIS/reputação já aparecem em forma inicial no notebook):

* Interface gráfica para visualização das conexões;
* Exportação para CSV/JSON;
* Histórico das conexões;
* Detecção de mudanças entre snapshots;
* Enriquecimento automático de IPs;
* Integração com WHOIS e APIs de reputação;
* Filtros por processo, porta e protocolo;
* Alertas para conexões específicas;
* Dashboard de monitoramento;
* Agendamento automático de coletas;
* Persistência em banco de dados.

---

## Status

🟢 **Concluído**

A versão atual implementa a coleta e organização de informações TCP/UDP e o relacionamento entre conexões, processos e serviços Windows.

O repositório também serve como base para futuras evoluções em **Network Monitoring, automação de segurança e análise de comportamento de processos**.

---

## 🤖 Autor

**Yuri Fernando Dubbern**

Engenharia Elétrica · Ciência da Computação · Inteligência Artificial ·
Sistemas Embarcados · Projeto de Hardware · Pesquisa e Desenvolvimento

[LinkedIn](https://www.linkedin.com/in/yuridubbern) · [GitHub](https://github.com/Yuri-Fernando) · [Lattes](http://lattes.cnpq.br/7151392692642166) · [Linktree](https://linktr.ee/yuri.f.dubbern)

---

## Licença

MIT — ver [LICENSE](LICENSE).
