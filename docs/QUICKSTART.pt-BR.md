# StackVigia: guia rápido (pt-BR)

O StackVigia é uma CLI em Python que analisa arquivos de configuração Terraform (`.tf`) e Kubernetes (`.yaml`, `.yml`) em busca de declarações inseguras, como SSH aberto para a internet, bucket S3 com ACL pública ou contêiner privilegiado. A análise é estática: o StackVigia só lê os arquivos, não executa Terraform nem kubectl e não acessa a rede, a nuvem ou um cluster.

A documentação completa está em inglês, no [README](../README.md). Este guia cobre apenas o essencial.

## Instalação

O projeto **não** publica o StackVigia no PyPI. Não use `pip install stackvigia`: esse comando pode falhar ou, se existir no PyPI um pacote de terceiros com esse nome, instalar algo que não tem relação com este projeto. Instale a partir de uma cópia deste repositório (ou de um sdist descompactado), com Python 3.11 ou mais recente:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --editable ".[dev]"
stackvigia --help
```

Esta é a versão 0.1.0. Qualquer lançamento oficial fica na página de Releases deste repositório no GitHub, não no PyPI. A execução nº 1 da CI passou em 27/12/2026 para o commit `03c1f49`, com testes no Python 3.11, 3.12, 3.13 e 3.14 e a verificação dos pacotes no Python 3.11. Esse resultado vale só para esse commit; os commits posteriores têm as próprias execuções. Localmente, a verificação foi feita apenas com o Python 3.14.4 no Linux.

## Primeiro uso

Os arquivos em [`examples/`](../examples/README.md) são entradas sintéticas para o scanner. Não servem para implantar nada: nunca rode `terraform apply` nem `kubectl apply` com eles.

```sh
stackvigia scan examples/clean                       # código 0: nenhum achado confirmado
stackvigia scan examples/findings                    # código 1: seis achados, um por regra
stackvigia scan examples/findings --fail-on critical # código 0: os mesmos seis achados, todos abaixo do limite
saida="$(mktemp -d)"
stackvigia scan examples/findings --format sarif > "$saida/stackvigia.sarif"   # código 1
```

O relatório SARIF fica em uma pasta temporária nova, criada pelo `mktemp -d`; apague-a com `rm -r "$saida"` quando terminar.

Os códigos de saída diferentes de zero acima são o resultado esperado, não falhas do comando. Em scripts, confira o código explicitamente; o [roteiro de demonstração](DEMO.md) usa uma função `expect` para isso.

No formato texto, a lista de arquivos vai para o stdout e os achados vão para o stderr. Com `--format json` ou `--format sarif`, o stdout contém só o relatório.

## Códigos de saída

| Código | Significado |
| --- | --- |
| `0` | Varredura completa, sem achado confirmado no nível de `--fail-on` ou acima. Achados abaixo desse limite continuam sendo listados |
| `1` | Pelo menos um achado no nível de `--fail-on` ou acima (padrão: `low`) |
| `2` | Erro de uso, como uma opção inválida |
| `3` | Erro fatal de entrada, como um caminho inexistente |
| `4` | Varredura parcial: algum arquivo não pôde ser lido ou interpretado; tem prioridade sobre o `1` |

O `--fail-on` (`low`, `medium`, `high`, `critical` ou `none`) muda apenas o código de saída. Todos os achados continuam aparecendo na saída e nos relatórios.

## O que o resultado significa

- Código `0` quer dizer que nenhum achado confirmado atingiu o limite escolhido em `--fail-on` (por padrão `low`, ou seja, qualquer achado). Com um limite mais alto, como `high` ou `critical`, ou com `none`, a varredura pode terminar com `0` e ainda assim listar achados abaixo do limite.
- Mesmo sem nenhum achado, o resultado vale só para a **configuração declarada** e para as seis regras existentes. Não é prova de que a infraestrutura é segura.
- Valores que dependem de variáveis ou expressões do Terraform não são avaliados. Eles aparecem como verificações não avaliadas, que são apenas informativas.
- Os relatórios não incluem trechos de código nem valores brutos, mas trazem caminhos de arquivos e nomes de recursos, que podem ser sensíveis.

## Licença

O código e a documentação do próprio projeto estão sob a [licença MIT](../LICENSE). O esquema SARIF 2.1.0 pertence à OASIS e **não** é distribuído com o projeto nem coberto por essa licença. As dependências são instaladas à parte e mantêm as próprias licenças.

O esquema só é necessário para rodar os testes e validar relatórios SARIF. Quem desenvolve o projeto baixa o arquivo oficial uma vez com `scripts/fetch_sarif_schema.py` e informa o caminho na variável `STACKVIGIA_SARIF_SCHEMA`; veja [SARIF schema fixture](../README.md#sarif-schema-fixture) (em inglês), inclusive para máquinas sem rede. As varreduras não usam o esquema e continuam totalmente offline.

## Próximos passos

- [Roteiro de demonstração](DEMO.md) com os comandos e a saída real (em inglês)
- [Referência das regras](RULES.md), com o escopo e as limitações de cada uma (em inglês)
