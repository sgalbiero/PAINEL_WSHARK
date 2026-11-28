# PAINEL_WSHARK

Painel web didático, local-first, para transformar capturas de rede em evidências verificáveis usando o [Wireshark MCP](https://github.com/bx33661/Wireshark-MCP).

O projeto foi pensado para aulas e laboratórios de Blue Team: cada achado separa observação de hipótese e apresenta frames, filtro de exibição, comando `tshark`, impacto e mitigação. Sem uma captura real, o painel abre em um cenário sintético claramente identificado como demonstração.

## Arquitetura

```text
Navegador ──HTTP local──> Gateway Node ──MCP/stdio──> wireshark-mcp ──> tshark
                              │
                              └── data/captures (ignorado pelo Git)
```

O navegador nunca acessa o PCAP diretamente. O gateway salva a captura em uma pasta local permitida, inicia o servidor MCP com o perfil `full` e organiza os resultados para a interface. Esse perfil é necessário para listar interfaces e usar `wireshark_capture`.

## Pré-requisitos

- Node.js 20+
- Python 3.10+
- Wireshark com `tshark` no `PATH`
- Wireshark MCP 4.x

No Windows, confirme primeiro:

```powershell
tshark --version
pip install "wireshark-mcp[index]"
wireshark-mcp doctor
```

## Executar

```powershell
npm install
npm start
```

Abra [http://127.0.0.1:4173](http://127.0.0.1:4173). O card no canto inferior esquerdo informa se a captura real está disponível. Sem Wireshark MCP, o painel permanece em estado vazio e não apresenta alertas ou dados fictícios.

Para desenvolvimento com recarga automática do servidor:

```powershell
npm run dev
```

## Configuração

Copie `.env.example` para `.env` e carregue as variáveis no seu ambiente, ou defina-as diretamente no terminal. Principais opções:

| Variável | Padrão | Uso |
| --- | --- | --- |
| `PORT` | `4173` | Porta do painel local |
| `WIRESHARK_MCP_COMMAND` | `wireshark-mcp` | Executável do servidor MCP |
| `WIRESHARK_MCP_ARGS` | `serve --profile full` | Argumentos do processo MCP; `full` habilita captura real |
| `MAX_CAPTURE_MB` | `500` | Limite de upload local |

O servidor define `WIRESHARK_MCP_ALLOWED_DIRS` automaticamente para `data/captures`, seguindo o modelo de segurança do Wireshark MCP 3.0+.
No Windows, os executáveis instalados em `C:\Program Files\Wireshark` também são detectados automaticamente, mesmo antes de reiniciar o computador ou atualizar o `PATH`.

## Fluxo de análise

1. O usuário escolhe uma interface autorizada e o painel chama `wireshark_list_interfaces` e `wireshark_capture`, ou fornece um PCAP existente.
2. `wireshark_open_file` valida e descobre a captura.
3. O painel coleta panorama, protocolos, endpoints, conversas e série temporal.
4. Sete detectores fazem a triagem de credenciais, scan, DNS, ARP, anomalias, beaconing e exfiltração.
5. Achados estruturados são exibidos com evidência e caminho de reprodução.

Detecção não equivale a incidente. A interface usa os estados **confirmado**, **candidato** e **não resolvido** para preservar essa diferença.

## Dispositivos observados ao vivo

O bloco **Dispositivos observados agora** executa snapshots passivos de cinco segundos e mantém uma janela móvel de 30 segundos. Ele contabiliza somente endereços privados que produziram tráfego visível na interface escolhida. Os PCAPs temporários desse monitor são removidos após cada contagem.

Essa contagem não equivale a um inventário completo: switches podem isolar tráfego entre outros equipamentos e dispositivos silenciosos podem estar ligados sem transmitir durante a janela. Para inventário ativo seria necessário um mecanismo separado de descoberta/ARP scan, com impacto e autorização próprios.

## Segurança e privacidade

- Capturas ficam em `data/captures/` e não são versionadas.
- O servidor escuta apenas em `127.0.0.1`.
- A captura ao vivo exige confirmação explícita na interface e usa o perfil `full`; a pasta permitida continua limitada a `data/captures/`.
- O servidor limita cada captura a 300 segundos e o Wireshark MCP limita o arquivo a 100 MiB.
- Credenciais não devem ser copiadas para relatórios; os detectores atuais do Wireshark MCP mascaram segredos na saída estruturada.

Use apenas capturas e redes para as quais você possui autorização.

## Verificação

```powershell
npm run check
npm run build
```

O build estático em `dist/` preserva o modo demonstração, mas uma análise real requer o gateway Node local.

## Próximos incrementos

- Persistência opcional de casos com `wireshark_case`.
- Índice DuckDB e timeline para capturas grandes.
- Captura ao vivo com consentimento explícito e perfil MCP separado.
- Exportação de relatório didático em Markdown/PDF.

## Créditos

- [Wireshark MCP](https://github.com/bx33661/Wireshark-MCP), de bx33661 — MIT.
- Wireshark e `tshark`, Wireshark Foundation.
