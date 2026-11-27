# Hardening de esteiras GitLab CI/CD — relatório técnico

**Instância:** GitLab Ultimate, self-managed, **18.11.14**, certificado autoassinado
**Alvos:** ~95% Kubernetes, ~5% VMs
**Base:** documentação oficial do GitLab, tag `v18.11.0-ee` (a sua versão) comparada com `master` (**19.7.0-pre**), baixada em 2026-11-27. As fontes estão no fim.

> **Limite desta análise.** Não consegui inspecionar o seu GitLab. O servidor MCP `gitlab` falhou com `Insufficient scope: required mcp`, então todo o conteúdo vem da documentação. O script de auditoria (`scripts/gitlab_audit.py`) foi testado só contra um servidor HTTPS falso com certificado autoassinado, não contra a sua instância. Rode-o e confira os resultados antes de agir sobre eles.

---

## 1. Resumo executivo

1. **O GitLab não tem controle nativo (GA) do tipo "só o grupo X pode executar jobs no runner Y".** O que existe é uma combinação de controles em camadas (seção 3). Juntos eles entregam o resultado que você quer. O recurso mais próximo de um ACL por job são os **runner controllers**, que existem na 18.11 mas são **Experiment** (seção 3.1).
2. **O desenho recomendado** vale para K8s e VMs. A cadeia é: *ref protegida* → *runner Protected + tag + sem untagged* → *protected environment com deployment approvals* → *agente K8s com `environments` + `protected_branches_only`* → *PEP com guard no `.pipeline-policy-pre`*. Cada elo fecha um atalho do elo anterior.
3. **O break-glass é um caminho paralelo e auditado, não um interruptor.** Ele usa uma tag `emergency-*` que só o grupo `break-glass-operators` cria, um ambiente `production-break-glass` com 1 aprovação do on-call de segurança, e issue e audit event automáticos (seção 6). Para o MR existe o `bypass_settings` nativo (GA na 18.6).
4. **Gaps de versão** (seção 7): nenhum recurso da lista de hardening depende de upgrade para existir na 18.11. Recomendo upgrade para a linha 19.x ainda assim, por três motivos:
   - bloqueio de JWT/OIDC para caminhos de namespace reaproveitados (**segurança, 19.1/19.4**);
   - bloqueio de MR por scan job falho nas approval policies (**GA 19.6**);
   - o comportamento do `.pipeline-policy-pre` virar permanente (**19.0**).
5. **Ações sem upgrade, prioridade alta** (seção 8): desligar o registration token de runner, marcar runners como *Protected*, desligar `run_untagged`, restringir *pipeline variables*, ativar a allowlist de job token, proteger ambientes de produção com approvals, aplicar approval policy e PEP via framework de compliance.

---

## 2. Matriz de requisitos

| Requisito | Controle GitLab | Tier | Disponível na 18.11? |
|---|---|---|---|
| Garantir aprovações no MR | Approval rules + settings (autor/committer não aprovam, reset ao novo commit, reautenticação) + Code Owners + **Merge request approval policy** | Premium/Ultimate | Sim |
| Aprovação obrigatória não-contornável | Approval policy com `approval_settings` (`block_branch_modification`, `prevent_pushing_and_force_pushing`) | Ultimate | Sim |
| Aprovação antes do deploy | **Protected environments + Deployment approvals** (`approval_rules`) | Premium/Ultimate | Sim |
| Runner só roda código "confiável" | Runner **Protected** (`access_level=ref_protected`) + branches/tags protegidos | Todos | Sim |
| Runner só roda jobs que o pedem | Tags + `run_untagged=false` | Todos | Sim |
| Runner dedicado a um time | Runner de **grupo/projeto**, `locked`, instance runners desligados | Todos | Sim |
| Só um grupo executa pipelines que chegam ao runner | Ref protegida (quem faz merge/push/cria tag) + guard na PEP + agente K8s por ambiente | Ultimate | Sim (composição) |
| Admission control por job (custom) | **Runner controllers** + Job Router | Ultimate | **Experiment**, flags `job_router*` desligadas |
| Impedir contorno do `.gitlab-ci.yml` | **Pipeline execution policy (PEP)**, `inject_policy`, `variables_override`, `skip_ci` | Ultimate | Sim |
| Quando algo falha: fluxo de emergência | `bypass_settings` (MR) + tag `emergency-*` + env `production-break-glass` + audit | Ultimate | Sim (composição) |
| Menor privilégio no K8s | `ci_access` do agente: `environments`, `protected_branches_only`, `access_as: ci_job` | Todos | Sim |
| Sem segredos estáticos | **ID tokens (OIDC)** + Vault/cloud | Todos | Sim |

---

## 3. O modelo: "quem pode executar o quê, onde"

### 3.1 O que o GitLab faz e o que não faz

- **Quem pode iniciar um pipeline** é decidido pelo papel no projeto e pela proteção da ref. Em branches protegidos, só quem tem permissão de *merge ou push* naquele branch pode rodar pipelines manuais (UI/API), agendados e por trigger, acionar ações manuais e dar retry ou cancelar jobs. Fonte: *Pipeline security on protected branches*.
- **Runner *Protected*** roda apenas jobs de branches/tags protegidos. Combinado com "só o grupo `release` cria tag `v*` e faz merge em `main`", o efeito é **só o grupo `release` consegue colocar código num runner protegido**.
- **Pipelines de MR** só acessam variáveis e runners protegidos se origem e destino forem protegidos, no mesmo projeto, e o usuário tiver acesso de push/merge ao destino (setting da 18.1: *Access protected resources in merge request pipelines*). Pipelines de fork nunca acessam.
- **Runner controllers** (admission control) são o mais próximo de um ACL por job. Na 18.11 e na `master` (19.7-pre):
  - status *Experiment*, "não pronto para produção";
  - flags `job_router`, `job_router_instance_runners` e `job_router_admission_control` **desligadas por padrão**;
  - exigem runner 18.9+ com `FF_USE_JOB_ROUTER=true`;
  - escopo só de instância ou de *instance runners* específicos (escopo de grupo/projeto é só proposta, issue 586419);
  - sem UI, só API;
  - você escreve o controller (há tutorial e exemplo de referência);
  - estado `dry_run` permite validar sem bloquear.

  **Recomendação:** pilotar em `dry_run`, mas não depender dele para a segurança.

### 3.2 A cadeia de defesa em profundidade

```
 Dev abre MR ─► [A] Approval policy (2 aprovações, SoD, reauth, sem force-push)
      │
      ▼
 merge em main / tag v* ─► [B] Ref protegida (só grupo "release" faz merge/cria tag)
      │
      ▼
 pipeline ─► [C] PEP: guard no .pipeline-policy-pre (quem iniciou ∈ grupo; ref protegida; sem override de variáveis)
      │            └─ falhou ⇒ todos os jobs seguintes são pulados (padrão desde 18.10)
      ▼
 job deploy ─► [D] Runner Protected + tag k8s-prod + sem untagged + allowed_images/namespace fixos
      │
      ▼
 environment: production ─► [E] Protected environment: deployers = grupo X; approvers = grupo Y (≠ X); sem auto-aprovação
      │
      ▼
 kubectl/helm ─► [F] Agente K8s: ci_access só p/ environments [production] e ref protegida; RBAC por access_as ci_job
```

Se um elo for burlado, o seguinte ainda segura. Exemplo: alguém consegue colocar um job no runner `k8s-prod`. Sem o ambiente `production` aprovado, o agente K8s recusa o acesso ao cluster.

---

## 4. Controles por tema, com exemplos

> Convenção dos exemplos de shell. `-k` desliga a validação do certificado autoassinado. Com uma CA interna, use `--cacert ca.pem`.
> ```bash
> export GITLAB_URL=https://gitlab.exemplo.local GITLAB_TOKEN=glpat-xxxx
> gl() { curl -sk --header "PRIVATE-TOKEN: $GITLAB_TOKEN" "$@"; }
> ```

### 4.1 Aprovações (MR)

**Settings do projeto** (Settings → Merge requests → Merge request approvals). Os campos da API estão em `GET/POST /projects/:id/approvals`:

| Setting | Campo | Valor-alvo |
|---|---|---|
| Prevent approval by MR creator | `merge_requests_author_approval` | `false` |
| Prevent approvals by users who add commits | `merge_requests_disable_committers_approval` | `true` |
| Prevent editing approval rules in MRs | `disable_overriding_approvers_per_merge_request` | `true` |
| Remove all approvals when commits are added | `reset_approvals_on_push` | `true` |
| Require re-authentication to approve | `require_reauthentication_to_approve` (substitui `require_password_to_approve`, deprecated na 16.9) | `true` |

```bash
gl --request POST "$GITLAB_URL/api/v4/projects/42/approvals" \
   --data merge_requests_author_approval=false \
   --data merge_requests_disable_committers_approval=true \
   --data disable_overriding_approvers_per_merge_request=true \
   --data reset_approvals_on_push=true \
   --data require_reauthentication_to_approve=true
```

Os settings de aprovação **cascateiam** de instância ou grupo de topo para os projetos. Prefira configurar no grupo.

**Branch protegido** (a base de tudo):
```bash
gl --request POST "$GITLAB_URL/api/v4/projects/42/protected_branches" \
   --data name=main --data push_access_level=0 --data merge_access_level=40 \
   --data allow_force_push=false --data code_owner_approval_required=true
```
Detalhe do docs: **"Allowed to push and merge" vazio não restringe nada.** Defina `No one` (`0`) explicitamente.

**Approval policy** (Ultimate): é o que o time de projeto *não consegue* desligar. Veja `examples/security-policy-project/.gitlab/security-policies/policy.yml`. Pontos principais:
- `rules: any_merge_request` com `branch_type: protected`;
- `approval_settings` sobrescrevem os settings do projeto;
- `block_branch_modification` impede remover a proteção do branch;
- `enforcement_type: warn` (GA na 18.9) é um **modo de teste**. Use na primeira semana de rollout para ver o impacto sem bloquear.

**CODEOWNERS** para `.gitlab-ci.yml`, `policy.yml` e `Dockerfile`/manifests de deploy. Com *Require approval from code owners* ativo no branch, ninguém altera a esteira sem o time de plataforma ou segurança.

### 4.2 Runners

**Fluxo de criação.** Use o fluxo novo (token `glrt-`, rastreável por dono). Desligue o registration token legado:
```bash
# Admin → Settings → CI/CD → Runner registration: desmarcar "Allow runner registration token"
# Runner de GRUPO de produção, já "Protected", sem untagged, com timeout:
gl --request POST "$GITLAB_URL/api/v4/user/runners" \
   --data runner_type=group_type --data group_id=77 \
   --data description=k8s-prod --data tag_list=k8s-prod \
   --data run_untagged=false --data access_level=ref_protected \
   --data maximum_timeout=3600
```
O comando devolve um `token` `glrt-…`, usado no `helm install` do runner.

**Endurecer um runner existente:**
```bash
gl --request PUT "$GITLAB_URL/api/v4/runners/17" \
   --data access_level=ref_protected --data run_untagged=false \
   --data maximum_timeout=3600 --data "tag_list=k8s-prod"
# project runner: --data locked=true
```

**Regras:**
- Runner de produção deve ser **de grupo ou de projeto**, nunca *instance*. Desabilite instance runners no grupo (`shared_runners_setting=disabled_and_unoverridable`).
- Marque **Protected** *e* `run_untagged=false`. Sem isso, qualquer job sem tag cai nele.
- `maximum_timeout` (mín. 600 s) limita abuso.
- Configure **rotação de token** em Settings → CI/CD (`runner_token_expiration_interval` e equivalentes de grupo/projeto).
- Gestão de registro: desmarque *Members of the project/group can create runners* se a criação deve ser centralizada. Existe também *New group runners can be registered* por grupo.

**Kubernetes (executor):** veja `examples/runner/config.toml`. O essencial, todos campos documentados:
- `namespace` dedicado, com `namespace_overwrite_allowed=""` e `service_account_overwrite_allowed=""` (o job não escolhe namespace nem SA);
- `privileged=false`, `allow_privilege_escalation=false`, `automount_service_account_token=false`;
- `allowed_images`, `allowed_services` e `allowed_pull_policies` restritos ao registry interno;
- `pod_security_context` com `run_as_non_root`;
- `namespace_per_job=true` se quiser isolamento forte (ignora `namespace` e `namespace_overwrite_allowed`);
- NetworkPolicy *deny-by-default* no namespace do runner.

**VMs:** a doc de segurança do runner destaca os riscos do **executor Shell**, em que o job roda como o usuário do runner no host. Para o ~5% em VMs:
- prefira executores efêmeros (docker-autoscaler / instance);
- uma VM-runner dedicada por ambiente, com tag `vm-prod` e *Protected*;
- evite `GIT_STRATEGY: fetch` em hosts compartilhados (a doc descreve o risco) e limpe o `.git` após cada build;
- credenciais via **ID token/OIDC** (Vault), não via variável estática.

### 4.3 Quem pode executar pipelines (matriz prática)

| Quero que… | Faça |
|---|---|
| Só o grupo `release` ponha código em prod | Protected branch: *Allowed to merge* = `release`, *push* = No one. Protected tag `v*`: *Allowed to create* = `release`. |
| Só ref protegida use o runner de prod | Runner `ref_protected` + `ci_access.protected_branches_only: true` no agente. |
| Ninguém injete variáveis maliciosas no pipeline | `ci_pipeline_variables_minimum_override_role = no_one_allowed` (use `spec:inputs`). Em lote para vários projetos: disponível desde a 18.4. |
| Ninguém "rode manualmente" fora do grupo | Guard na PEP (`policy-ci.yml`): checa `GITLAB_USER_ID ∈ grupo`. |
| Ninguém cancele pipeline alheio | `ci_restrict_pipeline_cancellation_role=maintainer`. |
| Job token não vaze entre projetos | Allowlist de job token ativa (`PATCH /projects/:id/job_token_scope`), mais *Enforce job token allowlist* na instância. |
| Fork não rode no projeto pai | `ci_allow_fork_pipelines_to_run_in_parent_project=false`. |

```bash
# variáveis de pipeline
gl --request PUT "$GITLAB_URL/api/v4/projects/42" --data ci_pipeline_variables_minimum_override_role=no_one_allowed
# default seguro para novos grupos: Admin → Settings → CI/CD → desmarcar "Allow pipeline variables by default in new groups" (18.1+)
```

### 4.4 Deploy: ambientes protegidos e deployment approvals

Segregação de funções: **quem faz deploy ≠ quem aprova.**

```bash
# deployers = grupo 111 ; aprovadores = grupos 134 (1 aprovação) e 135 (2 aprovações)
gl --request POST "$GITLAB_URL/api/v4/projects/42/protected_environments" \
  --header "Content-Type: application/json" \
  --data '{"name":"production",
           "deploy_access_levels":[{"group_id":111}],
           "approval_rules":[{"group_id":134,"required_approvals":1},{"group_id":135,"required_approvals":2}]}'
```
**Pontos de atenção documentados:**
- Os grupos precisam estar **convidados ao projeto**. Para *Allowed to deploy*, quem configura precisa ser membro direto do grupo.
- Por padrão só membros diretos aprovam. Marque *group inheritance* se precisar de herdados.
- Cada usuário dá **uma única aprovação** por deploy, mesmo em vários grupos de aprovação.
- O número de aprovações exigidas deve ser **menor** que o número de usuários autorizados a fazer deploy.
- Por padrão o usuário que disparou o pipeline **não aprova** o próprio deploy. Mantenha *Allow pipeline triggerer to approve deployment* desmarcado.
- Depois de aprovado, o job de deploy ainda precisa ser **executado manualmente**.
- Apagar uma approval rule apaga o histórico de quem aprovou (issue 506687).
- O `environment:` **não é suportado em jobs `trigger:`**. Não coloque o deploy num pipeline filho sem que o próprio job de deploy declare o `environment`, senão o gate não se aplica.
- Para padronizar entre muitos projetos, use **protected environments de grupo** (`/groups/:id/protected_environments`), por tier. Quem configura precisa ser Owner.

### 4.5 Kubernetes: o agente como último portão

O ponto mais forte do seu cenário (95% K8s). Se o deploy usa o **GitLab agent for Kubernetes**, restrinja o acesso (`examples/agent/config.yaml`):
```yaml
ci_access:
  groups:
    - id: plataforma/apps
      protected_branches_only: true     # GA desde 17.10
      environments: [production, production-break-glass]
      access_as:
        ci_job: {}                      # RBAC no cluster por grupo/projeto/ambiente do job
```
Com isso, um job que chegou ao runner mas **não** está num ambiente protegido e aprovado não enxerga o contexto do cluster. Use RBAC do K8s sobre as identidades `gitlab:ci_job`, `gitlab:project_env:<id>:<env>` e `gitlab:group_env_tier:<id>:<tier>`.

### 4.6 Pipeline execution policies (PEP)

Fonte da verdade da esteira que o time de projeto **não consegue contornar**. Ficam num *security policy project* e se aplicam via `policy_scope` (framework de compliance, projetos ou grupos). Arquivos: `examples/security-policy-project/`.

- Estratégia `inject_policy` (a `inject_ci` está deprecated desde a 17.9). `override_project_ci` só se você quiser *substituir* a esteira inteira.
- `variables_override: {allowed: false, exceptions: […]}` impede que variáveis de usuário/projeto/grupo sobrescrevam as da policy (allowlist). O guard precisa de uma variável externa (`GUARD_READ_TOKEN`), por isso ela está em `exceptions`.
- `skip_ci.allowed: false` impede fugir da policy com `[skip ci]`. **Isto não é break-glass**: `skip_ci` serve para *pular* pipelines, não para furar controles.
- `.pipeline-policy-pre`: se falhar (ou todos os jobs forem pulados), **todos os jobs seguintes são pulados**, inclusive `needs: []` e `when: always`. É o padrão desde a 18.10, mas o recurso está marcado **Beta** e na 18.11 um admin ainda pode desligar a flag `ensure_pipeline_policy_pre_succeeds`. O script verifica isso (check `I-10`).
- Não use `changes:` em jobs de segurança de policy: o resultado é imprevisível em branch pipelines.
- `suffix: never` faz o pipeline **falhar** se houver colisão de nome de job. Use o padrão (`on_conflict`) no primeiro rollout e endureça depois.
- A PEP roda **isolada**: não vê variáveis de grupo/projeto a não ser que `variables_override` permita. **Não coloque segredos no YAML da policy**: ele fica em texto no Git.
- Quem dispara pipelines com PEP precisa de acesso de leitura ao projeto da policy (configure *Pipeline execution policies* nas settings do security policy project).
- **Migre compliance pipelines antes de ativar PEP no mesmo projeto.** A doc avisa que a coexistência gera "comportamento imprevisível".
- **Security policy pipeline check** (18.11, Experiment, ativo por padrão): exige que todos os pipelines do último commit passem para liberar o merge.

### 4.7 Segredos e identidade da máquina

- **ID tokens** (`id_tokens:` + `aud`) no lugar de segredos estáticos. O Vault ou o cloud valida claims como `ref_protected`, `environment_protected`, `user_access_level`, `runner_id`, `project_path`, `groups_direct`. O `ref_protected=true` e o `environment_protected=true` na *bound claims* da role fecham a mesma lógica no lado do provedor.
- Variáveis de CI: *protected* e *masked*. Admin → CI/CD → *Protect CI/CD variables by default*.
- **Job token**: allowlist ligada, sem "allow any project".

---

## 5. Auditoria e rastreabilidade (base do break-glass)

- **Audit events** (instância, grupo e projeto; API `/audit_events`, `/groups/:id/audit_events`, `/projects/:id/audit_events`). No Ultimate você pode também fazer *streaming* para um SIEM.
- Alertas recomendados no SIEM:
  - criação de tag `emergency-*`;
  - deploy em `production-break-glass`;
  - uso de `bypass_settings` (gera audit event);
  - alteração de protected branch, protected environment, runner (`access_level`, tags) ou de arquivos de policy;
  - criação de runner/token.
- Tokens de break-glass (se existirem): PAT com expiração obrigatória (`require_personal_access_token_expiry`).

---

## 6. Fluxo de break-glass

### 6.1 Princípios

1. **Caminho separado, nunca desligar o normal.** A emergência usa uma ref própria e um ambiente próprio, com seus próprios gates (menores, mas existentes).
2. **Identidade forte e temporária.** Grupo `break-glass-operators` vazio por padrão; entra gente por incidente.
3. **Tudo registrado.** Tag, deploy, aprovação, motivo e issue automática.
4. **Só promove artefato já construído.** O deploy de emergência não faz build novo. Ele usa uma imagem já existente no registry, com tag referenciada em `emergency-<versão>`.
5. **Revisão obrigatória depois.** MR retroativo pelo fluxo normal em até 48 h.

### 6.2 Cenários de falha e o break-glass de cada um

| O que falhou / bloqueou | Break-glass | Auditoria |
|---|---|---|
| **MR travado**: aprovadores indisponíveis ou approval policy bloqueando | `bypass_settings.groups` → grupo `break-glass-operators` fura a exigência **informando motivo** na UI do MR. Push direto em branch protegido pela policy usa `-o security_policy.bypass_reason="INC-123"`. GA na 18.6. | Audit event e registro do motivo |
| **Gate de scan ou guard falhou**: falso-positivo, scanner fora | Tag `emergency-*`: a policy dispensa explicitamente o job de scan nessa ref e o guard exige o grupo break-glass (`policy-ci.yml`) | Tag criada pelo grupo, issue automática |
| **Aprovadores de deploy indisponíveis** | Ambiente `production-break-glass`: deploy = break-glass-operators; aprovação = **1** pessoa do `security-oncall` | Deployment approval com comentário (ticket) |
| **A própria plataforma de policy quebrou** (projeto da policy fora do ar, runner `policy-guard` fora) e *todo* pipeline falha | **Plano C**: MR de emergência no security policy project para `enabled: false` ou `policy_scope.projects.excluding` do projeto afetado. Exige 2 donos de segurança e reversão em até 4 h por issue com prazo. Não há botão nativo para isso. | MR + audit events do projeto de policy |

### 6.3 Runbook de acionamento (exemplo)

```bash
# 1) On-call adiciona o operador ao grupo break-glass (expires_at tem granularidade de DIA: remova explicitamente ao fim)
gl --request POST "$GITLAB_URL/api/v4/groups/222/members" --data user_id=555 --data access_level=30 --data expires_at=2026-11-28

# 2) Operador cria a tag de emergência sobre o SHA JÁ construído
gl --request POST "$GITLAB_URL/api/v4/projects/42/repository/tags" --data tag_name=emergency-1.8.3 --data ref=<SHA>

# 3) Pipeline roda: guard ok → scan dispensado só nesta ref → deploy:break-glass fica aguardando aprovação
# 4) Aprovação pelo security-oncall (com ticket):
gl --request POST "$GITLAB_URL/api/v4/projects/42/deployments/<DEPLOY_ID>/approval" --data status=approved --data comment="INC-1234 / impacto: ..."
# 5) Operador executa o job manualmente (a doc exige "run job manually" após aprovar)

# 6) Encerramento: remover membership, revisar a issue [BREAK-GLASS], abrir MR retroativo em até 48 h
gl --request DELETE "$GITLAB_URL/api/v4/groups/222/members/555"
```
Protected tag necessária (uma vez):
```bash
gl --request POST "$GITLAB_URL/api/v4/projects/42/protected_tags" \
   --data name='emergency-*' --data "allowed_to_create[][group_id]=222"
```
Faça um **simulado trimestral** em um projeto de staging e registre o tempo de acionamento.

### 6.4 Riscos do próprio break-glass (e mitigação)

| Risco | Mitigação |
|---|---|
| Virar atalho do dia a dia | Alerta no SIEM a cada uso, revisão mensal de métricas, meta de "zero uso fora de incidente" |
| Grupo permanente com gente demais | Grupo vazio por padrão; `expires_at` mais remoção por automação; 2FA obrigatório no grupo |
| Aprovador de emergência = operador | Grupos distintos; auto-aprovação desligada; 1 usuário dá 1 aprovação |
| Regra de exceção na policy ser reaproveitada | A exceção só vale para `emergency-*`, que só o grupo break-glass cria. Mude a regra apenas por MR no policy project, com CODEOWNERS de segurança |

---

## 7. Gaps de versão (18.11.14 → linha 19.x)

Método: comparei as notas de histórico da documentação `v18.11.0-ee` e `master` (**19.7.0-pre**) dos documentos de hardening. A lista cobre o que apareceu nesses documentos e **não é exaustiva**. Leia as release notes da 19.x antes de decidir a versão-alvo.

**Não encontrei, em nenhuma das duas versões, um ACL nativo de runner por usuário/grupo (GA).** Os runner controllers continuam *Experiment* na 19.7-pre, então o upgrade não resolve esse ponto sozinho.

| Versão | Mudança | Relevância para você |
|---|---|---|
| **19.0** | Novo modelo de execução da PEP GA: a flag `ensure_pipeline_policy_pre_succeeds` é removida e "falha no `.pipeline-policy-pre` pula o resto" vira **permanente** | **Alta.** Na 18.11 um admin ainda consegue desligar o comportamento |
| **19.1** | **Bloqueio de geração de JWT/OIDC em projetos renomeados/movidos para um caminho de namespace já usado** (mitiga *namespace-reclamation*). Na 19.4 ganha a setting `block_jwt_for_reclaimed_paths` | **Alta** se você usa OIDC com Vault/cloud (muito provável): corrige uma classe de bypass |
| 19.1 | Push com job token para projetos da allowlist, GA; *compliance framework templates* GA | Média |
| 19.2 | *Skip branch pipelines for merge requests* (beta) | Baixa |
| **19.3 → 19.6** | **Approval policies bloqueiam o MR quando um scan job falha** (intro 19.3, **GA 19.6**) | **Alta** para "quando falha": evita MR passar com scan quebrado |
| 19.5 | Claims `source_project_*` e `source_namespace_*` nos ID tokens (úteis em pipelines de MR); *Force stop* em Environments | Média |
| 19.6 | Autenticação exigida para a CI Lint API (setting de instância); limites de tamanho de variáveis de pipeline | Média/baixa |
| 19.7 | *Security policy pipeline check* **GA** (na 18.11 é Experiment); claim `target_audience` | Média |

**Recomendação:** planeje o upgrade para a última **19.x estável** com prioridade alta. O ganho principal é a correção do JWT para caminhos reaproveitados (19.1+) e o bloqueio por scan falho (19.6+). Confirme a última versão estável e o caminho de upgrade (paradas obrigatórias) em `about.gitlab.com/releases` e na ferramenta de upgrade path. Eu não consegui confirmar qual é a última estável.

**Disponível na 18.11 e talvez ainda não usado** (implante antes do upgrade): `bypass_settings` com usuários/grupos/papéis (GA 18.6), modo `warn` das approval policies (GA 18.9), `variables_override` na PEP (18.1), prefill de variáveis em pipelines manuais com PEP (18.5), restrição de pipeline variables em lote (18.4), *Allow pipeline variables by default* desligável (18.1) e `protected_branches_only` no agente (GA 17.10).

---

## 8. Plano de implantação

| Fase | Ação | Risco |
|---|---|---|
| **0 (semana 1)** | Rodar o script de auditoria; revisar achados; abrir backlog | Nenhum (somente leitura) |
| **1 (semanas 1–2)** | Desligar registration token; runners de prod → *Protected*, `run_untagged=false`, `maximum_timeout`; instance runners fora do grupo de prod; `ci_pipeline_variables_minimum_override_role`; allowlist de job token | Pipelines sem tag ou em branches não protegidos deixam de rodar. Avise os times |
| **2 (semanas 2–4)** | Protected branches e tags; protected environments de prod com approvals; agente K8s com `environments` + `protected_branches_only` | Deploys passam a exigir aprovação. Faça piloto em 2–3 projetos |
| **3 (semanas 4–6)** | Security policy project; approval policy em modo `warn`, depois `enforce`; PEP com guard. Migrar compliance pipelines antes | `suffix: never` e `.pipeline-policy-pre` podem quebrar pipelines. Comece com `on_conflict` e um framework piloto |
| **4 (semanas 6–8)** | Break-glass: grupos, tag protegida, ambiente, issue automática, alertas no SIEM, 1º simulado | Não ativar sem os alertas |
| **5** | Upgrade para a 19.x; piloto de runner controllers em `dry_run` | Janela de mudança, testes de regressão |

---

## 9. Como validar o que você já tem

### 9.1 Script de auditoria (somente leitura)

`scripts/gitlab_audit.py` (Python 3.9+, **somente stdlib**, sem `pip install`). Faz apenas `GET` e consultas GraphQL de leitura.

```bash
export GITLAB_URL=https://gitlab.exemplo.local
export GITLAB_TOKEN=glpat-xxxx      # escopo read_api; admin recomendado para os checks de instância e runners

# certificado autoassinado: NÃO valida TLS e silencia warnings
python3 scripts/gitlab_audit.py --insecure --group plataforma/apps
# ou valide com a sua CA interna (preferível):
python3 scripts/gitlab_audit.py --ca-bundle /etc/ssl/ca-interna.pem --group plataforma/apps
# opções úteis
python3 scripts/gitlab_audit.py --insecure --all-projects --out ./audit-hoje
python3 scripts/gitlab_audit.py --insecure --project grp/app-a --project grp/app-b --skip-instance
python3 scripts/gitlab_audit.py --insecure --group grp --fail-on FAIL      # exit 2 se houver FAIL (use em pipeline agendado)
```
`GITLAB_INSECURE=1` equivale a `--insecure`. Sem uma das duas opções, um certificado não confiável aborta com uma mensagem clara.

**Saída:** console colorido (FAIL/WARN/PASS/INFO/SKIP, com remediação) mais `findings.json`, `findings.csv` e `raw/` com as respostas brutas da API, para inspeção e comparação futuras (`diff` entre execuções).

| Check | O que valida | Esperado |
|---|---|---|
| `I-00` | Versão e edição | Ver seção 7 |
| `I-01` | `allow_runner_registration_token` | `false` |
| `I-02` | `require_personal_access_token_expiry` | `true` |
| `I-03/04/05` | Expiração/rotação de runner token (instância/grupo/projeto) | definida |
| `I-06` | Instance runners por padrão em projetos novos | `false` |
| `I-07` | Override de aprovadores por MR bloqueado | `true` |
| `I-08/09` | Flags do Job Router e runner controllers cadastrados | informativo |
| `I-10` | Flag `ensure_pipeline_policy_pre_succeeds` desligada | não pode estar `off` |
| `R-01…R-06` | Runner Protected, untagged, tags, `maximum_timeout`, instance runner com cara de prod, project runner não-locked | ver remediação |
| `G-01…G-04` | 2FA do grupo, instance runners no grupo, protected envs de grupo, policies herdadas | ver remediação |
| `P-01` | `ci_pipeline_variables_minimum_override_role` | `no_one_allowed` ou `owner` |
| `P-02a–g` | Pipeline verde p/ merge, forward deployment, fork, `public_jobs`, discussões, cancelamento, timeout | ver remediação |
| `P-03` | Allowlist de job token (`inbound_enabled`) | `true` |
| `P-04a–e` | Settings de aprovação do projeto | ver seção 4.1 |
| `P-05` | Regras de aprovação com ≥1 aprovação | ≥1 (ou policy cobrindo) |
| `P-06` | Branch default protegida: push = No one, sem force-push, Code Owners | ver remediação |
| `P-07` | Tags protegidas | ≥1 |
| `P-08` | Ambientes que casam `--prod-env-regex` estão protegidos, sem Developer em *deploy*, com approvals | ver remediação |
| `P-09` | Instance runners no projeto | desligado |
| `P-10a–d` | PEP e approval policies ativas (diretas + herdadas), `skip_ci`, uso de `inject_ci` | ≥1 de cada |
| `P-11` | Últimos deploys no ambiente break-glass (`--break-glass-env`) | informativo |

Limites do script:
- `SKIP` aparece quando o token não tem permissão ou o recurso não existe na sua versão.
- O endpoint `/features` só lista flags **alteradas**. Uma flag ausente está no valor padrão da versão.
- Os padrões `--prod-env-regex` e `--prod-tag-regex` são heurísticas. Ajuste aos seus nomes.
- Ele não lê o conteúdo do `.gitlab-ci.yml` nem avalia o RBAC dentro do cluster.

### 9.2 Verificações manuais (sem o script)

```bash
# versão e settings de instância
gl "$GITLAB_URL/api/v4/version"
gl "$GITLAB_URL/api/v4/application/settings" | jq '{allow_runner_registration_token, require_personal_access_token_expiry, runner_token_expiration_interval, shared_runners_enabled, disable_overriding_approvers_per_merge_request}'

# todos os runners e seus controles
for id in $(gl "$GITLAB_URL/api/v4/runners/all?per_page=100" | jq -r '.[].id'); do
  gl "$GITLAB_URL/api/v4/runners/$id" | jq '{id,description,runner_type,access_level,run_untagged,locked,maximum_timeout,tag_list,paused}'
done

# projeto: variáveis, job token, approvals, branches, tags, ambientes
P=42
gl "$GITLAB_URL/api/v4/projects/$P" | jq '{ci_pipeline_variables_minimum_override_role,only_allow_merge_if_pipeline_succeeds,ci_allow_fork_pipelines_to_run_in_parent_project,build_timeout}'
gl "$GITLAB_URL/api/v4/projects/$P/job_token_scope"
gl "$GITLAB_URL/api/v4/projects/$P/approvals"
gl "$GITLAB_URL/api/v4/projects/$P/approval_rules"
gl "$GITLAB_URL/api/v4/projects/$P/protected_branches" | jq '.[]|{name,push_access_levels,merge_access_levels,allow_force_push,code_owner_approval_required}'
gl "$GITLAB_URL/api/v4/projects/$P/protected_tags"
gl "$GITLAB_URL/api/v4/projects/$P/protected_environments"

# policies (PEP e approval) herdadas por um projeto, via GraphQL
gl --header 'Content-Type: application/json' "$GITLAB_URL/api/graphql" \
  --data '{"query":"query{project(fullPath:\"grp/app\"){securityPolicyProject{fullPath} pipelineExecutionPolicies(relationship: INHERITED){nodes{name enabled}} approvalPolicies(relationship: INHERITED){nodes{name enabled}}}}"}'

# runner controllers (Experiment)
gl "$GITLAB_URL/api/v4/runner_controllers"
```

**Pela UI:**
- Admin → CI/CD → Runners;
- grupo → Settings → CI/CD;
- projeto → Settings → CI/CD, Settings → Repository, Settings → Merge requests;
- Secure → Policies;
- Operate → Environments.

**Teste prático de eficácia** (vale mais que ler settings). Em um projeto de teste:
1. Como Developer, abra um MR que muda `tags:` para `k8s-prod`. O job **não pode** rodar (runner Protected).
2. Tente rodar um pipeline manual em `main`. Só quem pode fazer merge/push em `main` consegue.
3. Tente aprovar o próprio deploy. Deve ser recusado.
4. Crie `emergency-test` sem estar no grupo break-glass. O guard deve falhar e o resto do pipeline deve ser pulado.
5. Execute o simulado de break-glass de ponta a ponta em staging.

### 9.3 Inspeção contínua

Agende o script em um pipeline do projeto de plataforma (o certificado autoassinado exige `--insecure` ou a CA montada no runner):
```yaml
audit:gitlab-hardening:
  stage: test
  tags: [policy-guard]
  rules: [{ if: '$CI_PIPELINE_SOURCE == "schedule"' }]
  script:
    - python3 scripts/gitlab_audit.py --insecure --all-projects --out audit --fail-on FAIL
  artifacts: { when: always, paths: [audit/findings.json, audit/findings.csv], expire_in: 90 days }
```
Guarde o `GITLAB_TOKEN` como variável *masked + protected* (ou prefira um token de service account com escopo `read_api`).

---

## 10. Pontos que ficam por sua conta (e o que eu não verifiquei)

- **Não verifiquei nada na sua instância.** Os `FAIL`/`WARN` do script vão mostrar o estado real.
- **Os exemplos de YAML** (policy, guard, agente, `config.toml`) seguem os schemas da documentação, mas **precisam ser ajustados** (IDs de grupo/framework, registry, URLs) e **testados em um projeto piloto**. O guard (`policy-ci.yml`) é uma composição minha e não é um recurso nativo do GitLab. Ele depende de `GUARD_READ_TOKEN` (service account com `read_api`) e da lógica `members/all/:user_id`, e falha fechado: se não conseguir verificar, bloqueia.
- **Itens marcados Beta/Experiment na 18.11:** `.pipeline-policy-pre`, *security policy pipeline check* e runner controllers/job router. Não os trate como garantias de segurança finais.
- **`expires_at` de membro** tem granularidade de dia, então o break-glass precisa de remoção explícita (automação ou on-call).
- **O 18.11.14 é uma versão de patch** da linha 18.11. Confira se há patches de segurança mais novos na sua linha, independentemente do upgrade para a 19.x.

---

## 11. Fontes (documentação oficial)

Todas em `https://gitlab.com/gitlab-org/gitlab/-/blob/v18.11.0-ee/doc/…` (e `master` para comparação). No `docs.gitlab.com`, o equivalente está sob `https://docs.gitlab.com/…`.

- `ci/runners/configure_runners.md` — protected runners, tags, timeout, tokens
- `ci/runners/runners_scope.md` — instance/group/project runners, lock
- `ci/runners/job_router/_index.md` e `runner_controllers.md` — admission control (Experiment)
- `ci/environments/protected_environments.md` e `deployment_approvals.md`
- `user/application_security/policies/pipeline_execution_policies.md`
- `user/application_security/policies/merge_request_approval_policies.md` — `approval_settings`, `bypass_settings`, warn mode
- `user/project/merge_requests/approvals/settings.md` e `rules.md`
- `user/project/repository/branches/protected.md`, `user/project/protected_tags.md`
- `ci/pipelines/_index.md` (*Pipeline security on protected branches*) e `ci/pipelines/merge_request_pipelines.md`
- `ci/variables/_index.md` (*Restrict pipeline variables*), `ci/jobs/ci_job_token.md`, `ci/secrets/id_token_authentication.md`
- `administration/settings/continuous_integration.md`
- `user/clusters/agent/ci_cd_workflow.md` — `ci_access`, `environments`, `protected_branches_only`, `access_as`
- gitlab-runner `docs/executors/kubernetes/_index.md` e `docs/security/_index.md`
- API: `settings`, `projects`, `groups`, `runners`, `protected_*`, `merge_request_approvals`, `runner_controllers`, `project_job_token_scopes`, `audit_events`, GraphQL reference
