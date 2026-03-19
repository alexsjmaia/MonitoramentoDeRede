# Monitoramento de Rede

Aplicacao web em Python para cadastrar hosts por nome e IP, monitorar resposta ao ping e exibir o status no navegador.

## Recursos

- Tela separada para cadastro e exclusao de hosts monitorados
- Tela de painel dedicada para exibicao dos IPs monitorados
- Persistencia local em `data/hosts.json`
- Atualizacao automatica dos status a cada 5 segundos
- Modo painel em destaque apos 10 segundos sem interacao
- Indicador visual por cor:
  - Verde: host online
  - Laranja: host respondendo com lentidao
  - Vermelho: host sem resposta

## Como executar no Debian Jessie

1. Instale os pacotes necessarios:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip iputils-ping
```

2. Entre na pasta do projeto:

```bash
cd /usr/alex/MonitoramentoDeRede
```

3. Crie e ative um ambiente virtual:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

4. Instale as dependencias:

```bash
pip install -r requirements.txt
```

5. Execute a aplicacao:

```bash
python3 app.py
```

6. Abra no navegador:

[http://localhost:5000/cadastro](http://localhost:5000/cadastro)

## Fluxo de uso

- Use `/cadastro` para adicionar ou excluir hosts.
- Use `/monitor` para abrir o painel de monitoramento.
- Na tela `/cadastro`, depois de 10 segundos sem uso, o sistema volta automaticamente para `/monitor`.
- Na tela `/monitor`, depois de 10 segundos sem usar mouse, teclado ou toque, os controles somem e ficam somente os IPs monitorados em destaque.
- Cada card do painel mostra a latencia atual de rede.
- Quando um host cair, o sistema mostra um alerta temporario com o nome do host e depois volta ao painel.

## Diretorio do projeto

O codigo ja esta preparado para rodar em `/usr/alex/MonitoramentoDeRede`, porque usa caminhos relativos a partir da pasta do proprio projeto. Nao foi necessario alterar `app.py` para isso.

## Debian antigo

Este projeto foi ajustado para funcionar em Debian Jessie com Python 3.4, usando versoes antigas do Flask e dependencias compativeis com esse ambiente.

## Regras de status

- Ate `150 ms`: verde
- Acima de `150 ms`: laranja
- Sem resposta ao ping: vermelho

Se quiser, depois eu posso evoluir isso com:

- notificacoes por e-mail ou WhatsApp
- historico de indisponibilidade
- dashboard com graficos
- login de usuario
