# Hardening de esteiras GitLab CI/CD

Material de hardening para esteiras GitLab (Ultimate, self-managed, testado contra a documentação da **18.11**, com comparação até a **19.7-pre**), focado em ambientes **Kubernetes** com suporte a **VMs**.

Cobre: aprovações, execução restrita em runners específicos, quem pode executar pipelines, deploy com aprovação e um fluxo de **break-glass** auditado.

## Conteúdo

| Caminho | Descrição |
|---|---|
| [`RELATORIO-hardening-esteiras-gitlab.md`](RELATORIO-hardening-esteiras-gitlab.md) | Relatório completo: modelo de controles, exemplos, break-glass, gaps de versão, plano de implantação e como validar |
| [`scripts/gitlab_audit.py`](scripts/gitlab_audit.py) | Auditoria **somente leitura** do que já existe no GitLab (Python 3.9+, apenas stdlib) |
| [`examples/security-policy-project/`](examples/security-policy-project/) | `policy.yml` (PEP + approval policy com `bypass_settings`) e `policy-ci.yml` (guard e notificação de break-glass) |
| [`examples/app/.gitlab-ci.yml`](examples/app/.gitlab-ci.yml) | Deploy normal, break-glass e VM |
| [`examples/agent/config.yaml`](examples/agent/config.yaml) | `ci_access` do agente Kubernetes por ambiente e ref protegida |
| [`examples/runner/config.toml`](examples/runner/config.toml) | Runner Kubernetes endurecido |

## Uso rápido da auditoria

```bash
export GITLAB_URL=https://gitlab.exemplo.local
export GITLAB_TOKEN=glpat-xxxx   # escopo read_api; admin recomendado para checks de instância e runners

# Certificado autoassinado: não valida TLS e silencia warnings
python3 scripts/gitlab_audit.py --insecure --group meu-grupo

# Alternativa preferível: validar com a CA interna
python3 scripts/gitlab_audit.py --ca-bundle /caminho/ca.pem --group meu-grupo
```

Opções úteis:

- `--project grp/app` (repetível), `--all-projects`, `--skip-instance`
- `--out DIR`: grava `findings.json`, `findings.csv` e `raw/` (respostas brutas da API)
- `--fail-on FAIL|WARN`: exit code 2 se houver achados, para pipelines agendados
- `--prod-env-regex`, `--prod-tag-regex`, `--break-glass-env`: heurísticas ajustáveis

O script só faz `GET` e consultas GraphQL de leitura. Nada é alterado no GitLab. A tabela de checks (`I-*`, `R-*`, `G-*`, `P-*`) está na seção 9 do relatório.

## Avisos

- Os exemplos de YAML seguem os schemas da documentação, mas usam IDs e hostnames fictícios (`*.exemplo.local`). Ajuste e **teste em um projeto piloto** antes de aplicar.
- O guard em `policy-ci.yml` é uma composição própria, não um recurso nativo do GitLab.
- O script foi testado apenas contra um servidor HTTPS simulado. Valide os resultados na sua instância.
- Runner controllers, `.pipeline-policy-pre` e o *security policy pipeline check* são Experiment/Beta na 18.11.
