# Analisador-TCP-e-UDP

### Monitoramento e análise de conexões de rede no Windows

## Status

🟢 **Concluído — Projeto de portfólio / Network Monitoring & Cybersecurity**

Ferramenta desenvolvida em Python para **coleta, organização e análise de conexões TCP e UDP ativas no Windows**, utilizando PowerShell para identificar endereços, portas, processos responsáveis e, quando aplicável, os serviços associados a processos `svchost`.

O projeto combina automação de comandos do sistema operacional com processamento estruturado das informações de rede, facilitando a inspeção de conexões e a identificação dos processos relacionados.

---

## Sobre o projeto

A aplicação foi estruturada inicialmente a partir de comandos PowerShell destinados à coleta de informações de endpoints TCP e UDP.

O objetivo é transformar informações de baixo nível da pilha de rede em uma visão mais organizada, relacionando:

```text
Conexão
   ↓
Endereço / Porta
   ↓
Processo
   ↓
Serviço associado
```

Esse fluxo permite analisar quais processos estão associados às conexões de rede ativas e, em casos específicos, identificar os serviços executados por instâncias de `svchost`.

---

## Funcionalidades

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

---

# Arquitetura

```text
              Windows Network Stack
                       ↓
             PowerShell Commands
                  ↙         ↘
                 TCP       UDP
                  ↓         ↓
            Process Info / PID
                  ↓
           svchost Service Mapping
                  ↓
             Python Analysis
                  ↓
          Structured Network Data
```

---

# Coleta TCP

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

### Informações coletadas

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

# Coleta UDP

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

### Informações coletadas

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

# Relação entre Processos e Serviços

Um dos pontos principais do projeto é tratar o caso de processos `svchost`.

Como múltiplos serviços do Windows podem compartilhar esse processo, o pipeline consulta `Win32_Service` e relaciona o `ProcessId` dos serviços ao PID identificado na conexão.

```text
Network Connection
        ↓
OwningProcess
        ↓
Process ID
        ↓
svchost.exe?
        ↓
Win32_Service
        ↓
Associated Services
```

Isso adiciona uma camada de contexto à análise das conexões de rede.

---

# Como Executar

## Requisitos

* Windows;
* Python;
* PowerShell;
* Permissões adequadas para consulta dos processos e serviços do sistema.

---

## Execução

Clone o repositório:

```bash
git clone <repo-url>
cd Analisador-TCP-e-UDP
```

Instale as dependências, caso o projeto possua um arquivo `requirements.txt`:

```bash
pip install -r requirements.txt
```

Execute o script Python conforme a estrutura disponível no repositório.

> Alguns comandos PowerShell podem exigir execução com permissões elevadas dependendo das informações consultadas no sistema.

---

# Estrutura do Projeto

Uma estrutura recomendada para a organização do código é:

```text
Analisador-TCP-e-UDP/
│
├── src/
│   ├── tcp/
│   ├── udp/
│   ├── processes/
│   └── services/
│
├── scripts/
│   ├── tcp.ps1
│   └── udp.ps1
│
├── outputs/
│
├── requirements.txt
└── README.md
```

> Ajuste a árvore acima conforme a estrutura efetivamente presente no repositório.

---

# O que este projeto demonstra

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

# Aplicações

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

# Limitações

* A coleta depende dos recursos disponíveis no Windows;
* Algumas informações podem não estar disponíveis para processos encerrados;
* A associação de serviços é especialmente relevante para processos `svchost`;
* O projeto não constitui, por si só, um IDS/IPS ou ferramenta completa de análise de tráfego;
* A saída representa o estado observado durante a coleta e pode mudar continuamente conforme os processos e conexões do sistema.

---

# Melhorias Futuras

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

# Status do Projeto

🟢 **Concluído**

A versão atual implementa a coleta e organização de informações TCP/UDP e o relacionamento entre conexões, processos e serviços Windows.

O repositório também serve como base para futuras evoluções em **Network Monitoring, automação de segurança e análise de comportamento de processos**.

---

# Tecnologias

| Categoria | Tecnologia                         |
| --------- | ---------------------------------- |
| Linguagem | Python                             |
| Sistema   | Windows                            |
| Automação | PowerShell                         |
| Rede      | TCP / UDP                          |
| Processos | Windows Process API / PowerShell   |
| Serviços  | Win32_Service / WMI                |
| Segurança | Network Monitoring / Cybersecurity |

---

# Autor

**Yuri Fernando Dubbern**

AI/ML Engineer · Data Engineering · Automation · Cybersecurity

[LinkedIn](https://www.linkedin.com/in/yuridubbern) · [GitHub](https://github.com/Yuri-Fernando) · [Lattes](http://lattes.cnpq.br/7151392692642166) · [Linktree](https://linktr.ee/yuri.f.dubbern)
