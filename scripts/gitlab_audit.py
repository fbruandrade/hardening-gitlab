#!/usr/bin/env python3
"""
gitlab_audit.py - Auditoria SOMENTE-LEITURA do hardening de esteiras GitLab (Ultimate, self-managed).

Valida o que o relatorio recomenda: runners, aprovacoes, branches/tags protegidos,
ambientes protegidos (+ deployment approvals), pipeline variables, job token,
security policies (PEP / approval policy) e trilha de break-glass.

- Somente stdlib (Python 3.9+), nenhuma dependencia para instalar.
- Somente chamadas GET (e POST /api/graphql com queries de leitura). Nada e alterado.
- Certificado autoassinado: use --insecure (ou GITLAB_INSECURE=1) para NAO validar TLS
  e silenciar os warnings, ou --ca-bundle /caminho/ca.pem para validar com sua CA interna.

Exemplos:
  export GITLAB_URL=https://gitlab.exemplo.local
  export GITLAB_TOKEN=glpat-xxxx            # escopo read_api; admin recomendado p/ checks de instancia
  ./gitlab_audit.py --insecure --group plataforma/esteiras
  ./gitlab_audit.py --insecure --project plataforma/app-a --project plataforma/app-b
  ./gitlab_audit.py --insecure --all-projects --out ./audit-2026-11-27
  ./gitlab_audit.py --insecure --group meu-grupo --fail-on FAIL    # exit code 2 se houver FAIL (CI)
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from pathlib import Path

# --------------------------------------------------------------------------- #
# Modelo de achados
# --------------------------------------------------------------------------- #
PASS, WARN, FAIL, INFO, SKIP = "PASS", "WARN", "FAIL", "INFO", "SKIP"
ORDER = {FAIL: 0, WARN: 1, SKIP: 2, INFO: 3, PASS: 4}
COLORS = {FAIL: "\033[31m", WARN: "\033[33m", PASS: "\033[32m", INFO: "\033[36m", SKIP: "\033[90m"}


@dataclass
class Finding:
    check: str
    status: str
    scope: str            # instance | group:<path> | project:<path> | runner:<id>
    message: str
    evidence: dict = field(default_factory=dict)
    remediation: str = ""


FINDINGS: list[Finding] = []


def add(check, status, scope, message, evidence=None, remediation=""):
    FINDINGS.append(Finding(check, status, scope, message, evidence or {}, remediation))


# --------------------------------------------------------------------------- #
# Cliente HTTP (stdlib)
# --------------------------------------------------------------------------- #
class ApiError(Exception):
    def __init__(self, status, url, body=""):
        super().__init__(f"HTTP {status} em {url}")
        self.status, self.url, self.body = status, url, body


class GitLab:
    def __init__(self, base, token, insecure=False, ca_bundle=None, timeout=30, raw_dir=None):
        self.base = base.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.raw_dir = raw_dir
        self._raw_n = 0
        if insecure:
            # Desabilita verificacao de certificado/hostname e silencia warnings.
            self.ctx = ssl.create_default_context()
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
            warnings.filterwarnings("ignore")
        elif ca_bundle:
            self.ctx = ssl.create_default_context(cafile=ca_bundle)
        else:
            self.ctx = ssl.create_default_context()

    def _save_raw(self, label, data):
        if not self.raw_dir:
            return
        self._raw_n += 1
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", label)[:120]
        (self.raw_dir / f"{self._raw_n:04d}_{safe}.json").write_text(
            json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

    def _request(self, method, url, body=None, retries=3):
        headers = {"PRIVATE-TOKEN": self.token, "Accept": "application/json",
                   "User-Agent": "gitlab-hardening-audit/1.0"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        for attempt in range(retries):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as r:
                    payload = r.read().decode("utf-8", "replace")
                    return (json.loads(payload) if payload.strip() else None), dict(r.headers)
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < retries - 1:
                    time.sleep(int(e.headers.get("Retry-After", "5")))
                    continue
                raise ApiError(e.code, url, e.read().decode("utf-8", "replace")[:300])
            except (urllib.error.URLError, TimeoutError) as e:
                if attempt < retries - 1:
                    time.sleep(2)
                    continue
                raise ApiError(0, url, str(e))

    def get(self, path, params=None, label=None):
        url = f"{self.base}/api/v4{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data, _ = self._request("GET", url)
        self._save_raw(label or path, data)
        return data

    def get_all(self, path, params=None, label=None, limit=5000):
        params = dict(params or {}, per_page=100)
        out, page = [], 1
        while True:
            url = f"{self.base}/api/v4{path}?" + urllib.parse.urlencode(dict(params, page=page))
            data, hdr = self._request("GET", url)
            if not isinstance(data, list):
                out = data
                break
            out.extend(data)
            nxt = next((v for k, v in hdr.items() if k.lower() == "x-next-page"), "")
            if not nxt or len(out) >= limit:
                break
            page = int(nxt)
        self._save_raw(label or path, out)
        return out

    def graphql(self, query, variables=None, label="graphql"):
        url = f"{self.base}/api/graphql"
        data, _ = self._request("POST", url, {"query": query, "variables": variables or {}})
        self._save_raw(label, data)
        if data and data.get("errors"):
            raise ApiError(200, url, json.dumps(data["errors"])[:300])
        return data["data"]


def enc(path_or_id):
    return urllib.parse.quote(str(path_or_id), safe="")


def safe(fn, check, scope, what):
    """Executa fn(); 401 aborta, 403/404 viram SKIP."""
    try:
        return fn()
    except ApiError as e:
        if e.status == 401:
            sys.exit("401 Unauthorized: token invalido/expirado.")
        if e.status == 0 and "CERTIFICATE" in e.body.upper():
            sys.exit("Falha TLS (certificado nao confiavel/autoassinado). Use --insecure "
                     "(ou GITLAB_INSECURE=1) ou --ca-bundle /caminho/ca.pem.\n" + e.body)
        why = {403: "sem permissao", 404: "indisponivel/nao encontrado", 0: "falha de conexao"}.get(e.status, f"HTTP {e.status}")
        add(check, SKIP, scope, f"{what}: {why}", {"url": e.url, "body": e.body})
        return None


# --------------------------------------------------------------------------- #
# Checks de INSTANCIA (requerem admin; sem admin viram SKIP)
# --------------------------------------------------------------------------- #
def audit_instance(gl: GitLab, args):
    s = "instance"
    ver = safe(lambda: gl.get("/version"), "I-00", s, "GET /version")
    if ver:
        v = ver.get("version", "?")
        major = int(re.match(r"(\d+)", v).group(1)) if re.match(r"\d+", v) else 0
        add("I-00", INFO, s, f"Versao do GitLab: {v} (enterprise={ver.get('enterprise')})", ver,
            "Ver secao 'Gaps de versao' do relatorio: runner controllers evoluem a cada release; "
            "planeje upgrade para a linha 19.x." if major < 19 else "")

    st = safe(lambda: gl.get("/application/settings"), "I-01", s, "GET /application/settings (admin)")
    if st:
        def chk(cid, key, ok, msg_ok, msg_bad, rem, bad_status=FAIL):
            val = st.get(key, "<ausente>")
            add(cid, PASS if ok(val) else bad_status, s, (msg_ok if ok(val) else msg_bad) + f" [{key}={val}]",
                {key: val}, "" if ok(val) else rem)

        chk("I-01", "allow_runner_registration_token", lambda v: v is False,
            "Registration token de runner desativado", "Registration token de runner AINDA permitido (legado)",
            "Admin > Settings > CI/CD > Runner registration: desmarcar 'Allow runner registration token'. "
            "Use authentication tokens (glrt-) via fluxo de criacao de runner.")
        chk("I-02", "require_personal_access_token_expiry", lambda v: v is True,
            "PAT exige data de expiracao", "PAT sem expiracao obrigatoria",
            "Settings > General > Account and limit: exigir expiracao (tokens de break-glass devem ser curtos).", WARN)
        for cid, key in (("I-03", "runner_token_expiration_interval"),
                         ("I-04", "group_runner_token_expiration_interval"),
                         ("I-05", "project_runner_token_expiration_interval")):
            chk(cid, key, lambda v: v not in (None, "<ausente>", 0),
                "Rotacao automatica de runner token configurada", "Sem expiracao/rotacao de runner token",
                "Settings > CI/CD > Continuous Integration and Deployment: definir 'Runner authentication token expiration'.", WARN)
        chk("I-06", "shared_runners_enabled", lambda v: v is False,
            "Instance runners NAO habilitados por padrao em novos projetos",
            "Instance runners habilitados por padrao em novos projetos",
            "Desabilitar o default; conceder runners por grupo/projeto (principio do menor privilegio).", WARN)
        chk("I-07", "disable_overriding_approvers_per_merge_request", lambda v: v is True,
            "Override de aprovadores por MR bloqueado (instancia)", "Aprovadores podem ser alterados por MR",
            "Settings > Merge request approvals: bloquear 'Prevent editing approval rules in merge requests'.", WARN)

    # Runners (admin)
    runners = safe(lambda: gl.get_all("/runners/all", label="runners_all"), "R-00", s, "GET /runners/all (admin)")
    if runners is not None:
        for r in runners:
            audit_runner(gl, r["id"], args)

    # Feature flags relevantes (job router / runner controllers - EXPERIMENT)
    feats = safe(lambda: gl.get("/features"), "I-08", s, "GET /features (admin)")
    if feats is not None:
        wanted = {"job_router", "job_router_instance_runners", "job_router_admission_control",
                  "ensure_pipeline_policy_pre_succeeds", "security_policy_pipeline_check"}
        state = {f["name"]: f.get("state") for f in feats if f["name"] in wanted}
        if state.get("ensure_pipeline_policy_pre_succeeds") == "off":
            add("I-10", FAIL, s, "Flag ensure_pipeline_policy_pre_succeeds DESLIGADA: falha no .pipeline-policy-pre "
                "NAO bloqueia jobs com 'when: always'/'needs: []'", state,
                "Remover o override: Feature.enable(:ensure_pipeline_policy_pre_succeeds) (rails console) ou /api/v4/features/<nome> value=true.")
        add("I-08", INFO, s, "Feature flags do Job Router/Runner Controllers (Experiment): "
            + (", ".join(f"{k}={v}" for k, v in state.items()) or "nenhuma definida explicitamente")
            + " | /features so lista flags alteradas; ausente = default da versao "
            "(job_router*: off; ensure_pipeline_policy_pre_succeeds e security_policy_pipeline_check: on)", state)
    rc = safe(lambda: gl.get("/runner_controllers"), "I-09", s, "GET /runner_controllers")
    if rc is not None:
        add("I-09", INFO, s, f"Runner controllers cadastrados: {len(rc)}", {"controllers": rc})


_runner_seen: set[int] = set()


def audit_runner(gl: GitLab, rid: int, args):
    if rid in _runner_seen:
        return
    _runner_seen.add(rid)
    s = f"runner:{rid}"
    r = safe(lambda: gl.get(f"/runners/{rid}", label=f"runner_{rid}"), "R-00", s, "GET /runners/:id")
    if not r:
        return
    name = r.get("description") or r.get("name") or str(rid)
    rtype = r.get("runner_type")
    tags = r.get("tag_list") or []
    prodlike = bool(re.search(args.prod_tag_regex, " ".join(tags + [name]), re.I))
    ev = {k: r.get(k) for k in ("id", "description", "runner_type", "access_level", "run_untagged", "locked",
                                "maximum_timeout", "tag_list", "paused", "active", "online", "status",
                                "executor_type", "version")}
    if r.get("access_level") != "ref_protected":
        add("R-01", FAIL if prodlike else WARN, s,
            f"Runner '{name}' NAO e 'Protected' (roda jobs de branches/tags nao protegidos)"
            + (" e parece ser de PRODUCAO" if prodlike else ""), ev,
            "Editar runner > marcar 'Protected' (API: PUT /runners/:id access_level=ref_protected).")
    else:
        add("R-01", PASS, s, f"Runner '{name}' protegido (ref_protected)", ev)
    if r.get("run_untagged"):
        add("R-02", FAIL if prodlike else WARN, s, f"Runner '{name}' aceita jobs SEM tag", ev,
            "Desmarcar 'Run untagged jobs' (API: run_untagged=false). Forca o job a pedir o runner explicitamente por tag.")
    if not tags:
        add("R-03", WARN, s, f"Runner '{name}' sem tags", ev, "Definir tags por ambiente/funcao (ex.: k8s-prod).")
    if not r.get("maximum_timeout"):
        add("R-04", WARN, s, f"Runner '{name}' sem maximum_timeout", ev,
            "PUT /runners/:id maximum_timeout=<segundos> (min. 600) para limitar jobs presos/abuso.")
    if rtype == "instance_type" and prodlike:
        add("R-05", FAIL, s, f"Runner de producao '{name}' e INSTANCE runner (qualquer projeto pode ser habilitado)", ev,
            "Migrar para group/project runner dedicado ao grupo de producao.")
    if rtype == "project_type" and not r.get("locked"):
        add("R-06", WARN, s, f"Project runner '{name}' NAO esta 'locked' (pode ser habilitado em outros projetos)", ev,
            "Marcar 'Lock to current projects'.")


# --------------------------------------------------------------------------- #
# Checks de GRUPO
# --------------------------------------------------------------------------- #
POLICY_GQL_GROUP = """
query($p:ID!){ group(fullPath:$p){ securityPolicyProject{ fullPath }
  pipelineExecutionPolicies(relationship: INHERITED){ nodes{ name enabled } }
  approvalPolicies(relationship: INHERITED){ nodes{ name enabled } } } }"""
POLICY_GQL_PROJECT = """
query($p:ID!){ project(fullPath:$p){ securityPolicyProject{ fullPath }
  pipelineExecutionPolicies(relationship: INHERITED){ nodes{ name enabled yaml } }
  approvalPolicies(relationship: INHERITED){ nodes{ name enabled yaml } } } }"""


def audit_group(gl: GitLab, group, args):
    gid = group["id"]
    path = group["full_path"]
    s = f"group:{path}"
    g = safe(lambda: gl.get(f"/groups/{gid}", label=f"group_{gid}"), "G-00", s, "GET /groups/:id") or group
    ev = {k: g.get(k) for k in ("shared_runners_setting", "require_two_factor_authentication",
                                "share_with_group_lock", "prevent_sharing_groups_outside_hierarchy")}
    if g.get("require_two_factor_authentication"):
        add("G-01", PASS, s, "2FA obrigatorio no grupo", ev)
    else:
        add("G-01", WARN, s, "2FA NAO obrigatorio no grupo (aprovadores/deployers devem ter 2FA)", ev,
            "Group > Settings > General > Permissions: Require 2FA.")
    if g.get("shared_runners_setting") == "enabled":
        add("G-02", WARN, s, "Instance runners habilitados para o grupo", ev,
            "Group > Settings > CI/CD > Runners: desabilitar instance runners e usar group runners protegidos.")
    # runners do grupo
    runners = safe(lambda: gl.get_all(f"/groups/{gid}/runners", label=f"group_{gid}_runners"), "R-00", s, "GET /groups/:id/runners")
    for r in runners or []:
        audit_runner(gl, r["id"], args)
    # protected environments de grupo
    pe = safe(lambda: gl.get(f"/groups/{gid}/protected_environments", label=f"group_{gid}_protenv"), "G-03", s,
              "GET /groups/:id/protected_environments")
    if pe is not None:
        add("G-03", INFO if pe else WARN, s, f"Protected environments no NIVEL DE GRUPO: {len(pe)}",
            {"names": [e.get("name") for e in pe]},
            "" if pe else "Considere group-level protected environments (tiers production/staging) para forcar o padrao em todos os projetos.")
    # policies
    d = safe(lambda: gl.graphql(POLICY_GQL_GROUP, {"p": path}, f"group_{gid}_policies"), "G-04", s, "GraphQL policies do grupo")
    if d and d.get("group"):
        spp = (d["group"].get("securityPolicyProject") or {}).get("fullPath")
        pep = d["group"]["pipelineExecutionPolicies"]["nodes"]
        apr = d["group"]["approvalPolicies"]["nodes"]
        add("G-04", PASS if (pep and apr) else WARN, s,
            f"Security policy project={spp}; PEP={len(pep)}; Approval policies={len(apr)}",
            {"security_policy_project": spp, "pep": pep, "approval": apr},
            "" if (pep and apr) else "Criar PEP (inject_policy) e approval policy no security policy project do grupo.")


# --------------------------------------------------------------------------- #
# Checks de PROJETO
# --------------------------------------------------------------------------- #
ROLE_NAME = {0: "No one", 30: "Developer", 40: "Maintainer", 60: "Admin"}


def lv(levels):
    out = []
    for a in levels or []:
        if a.get("user_id"):
            out.append(f"user:{a['user_id']}")
        elif a.get("group_id"):
            out.append(f"group:{a['group_id']}")
        else:
            out.append(ROLE_NAME.get(a.get("access_level"), str(a.get("access_level"))))
    return out


def audit_project(gl: GitLab, proj, args):
    pid = proj["id"]
    path = proj["path_with_namespace"]
    s = f"project:{path}"
    p = safe(lambda: gl.get(f"/projects/{pid}", label=f"project_{pid}"), "P-00", s, "GET /projects/:id") or proj
    branch = p.get("default_branch") or "main"

    # --- P-01 pipeline variables
    role = p.get("ci_pipeline_variables_minimum_override_role")
    ev = {"ci_pipeline_variables_minimum_override_role": role}
    if role in ("no_one_allowed", "owner"):
        add("P-01", PASS, s, f"Pipeline variables restritas ({role})", ev)
    elif role == "maintainer":
        add("P-01", WARN, s, "Pipeline variables liberadas a Maintainer+", ev,
            "PUT /projects/:id ci_pipeline_variables_minimum_override_role=no_one_allowed (use inputs).")
    else:
        add("P-01", FAIL if role == "developer" else WARN, s, f"Pipeline variables liberadas a Developer+ ou indefinido ({role})", ev,
            "PUT /projects/:id ci_pipeline_variables_minimum_override_role=no_one_allowed")

    # --- P-02 hardening geral de CI
    checks = [
        ("P-02a", "only_allow_merge_if_pipeline_succeeds", True, "Merge exige pipeline verde"),
        ("P-02b", "ci_forward_deployment_enabled", True, "Bloqueia deploy job desatualizado (prevent outdated deployment jobs)"),
        ("P-02c", "ci_allow_fork_pipelines_to_run_in_parent_project", False, "Pipelines de fork NAO rodam no projeto pai"),
        ("P-02d", "public_jobs", False, "Logs/artefatos de job nao publicos"),
        ("P-02e", "only_allow_merge_if_all_discussions_are_resolved", True, "Merge exige discussoes resolvidas"),
    ]
    for cid, key, want, desc in checks:
        val = p.get(key)
        add(cid, PASS if val == want else WARN, s, f"{desc} [{key}={val}]", {key: val},
            "" if val == want else f"PUT /projects/:id {key}={str(want).lower()}")
    cancel = p.get("ci_restrict_pipeline_cancellation_role")
    if cancel in ("maintainer", "owner", "admin", "no_one"):
        add("P-02f", PASS, s, f"Cancelamento de pipeline restrito ({cancel})", {"ci_restrict_pipeline_cancellation_role": cancel})
    else:
        add("P-02f", WARN, s, f"Cancelamento de pipeline liberado a Developer ({cancel})",
            {"ci_restrict_pipeline_cancellation_role": cancel},
            "PUT /projects/:id ci_restrict_pipeline_cancellation_role=maintainer")
    bt = p.get("build_timeout")
    add("P-02g", PASS if bt and bt <= 7200 else WARN, s, f"build_timeout={bt}s", {"build_timeout": bt},
        "" if bt and bt <= 7200 else "Reduzir build_timeout (<= 2h) para limitar abuso de runner.")

    # --- P-03 job token allowlist
    jt = safe(lambda: gl.get(f"/projects/{pid}/job_token_scope", label=f"project_{pid}_jobtoken"), "P-03", s, "job_token_scope")
    if jt is not None:
        ok = jt.get("inbound_enabled") is True
        add("P-03", PASS if ok else FAIL, s, f"Job token allowlist (inbound) ativo={jt.get('inbound_enabled')}", jt,
            "" if ok else "Settings > CI/CD > Job token permissions: habilitar allowlist (ou 'Enforce' no nivel de instancia).")

    # --- P-04 approval settings
    ap = safe(lambda: gl.get(f"/projects/{pid}/approvals", label=f"project_{pid}_approvals"), "P-04", s, "GET approvals")
    if ap is not None:
        reauth = ap.get("require_reauthentication_to_approve", ap.get("require_password_to_approve"))
        wants = [
            ("P-04a", "merge_requests_author_approval", False, "Autor NAO pode aprovar o proprio MR"),
            ("P-04b", "merge_requests_disable_committers_approval", True, "Quem commitou NAO pode aprovar"),
            ("P-04c", "reset_approvals_on_push", True, "Novos commits removem aprovacoes"),
            ("P-04d", "disable_overriding_approvers_per_merge_request", True, "Regras de aprovacao nao editaveis no MR"),
        ]
        for cid, key, want, desc in wants:
            val = ap.get(key)
            add(cid, PASS if val == want else FAIL, s, f"{desc} [{key}={val}]", {key: val},
                "" if val == want else f"POST /projects/:id/approvals {key}={str(want).lower()}")
        add("P-04e", PASS if reauth else WARN, s, f"Reautenticacao para aprovar={reauth}", {"reauth": reauth},
            "" if reauth else "POST /projects/:id/approvals require_reauthentication_to_approve=true")

    rules = safe(lambda: gl.get_all(f"/projects/{pid}/approval_rules", label=f"project_{pid}_approval_rules"), "P-05", s, "approval_rules")
    if rules is not None:
        real = [r for r in rules if r.get("approvals_required", 0) >= 1]
        add("P-05", PASS if real else WARN, s, f"Regras de aprovacao do projeto com >=1 aprovacao: {len(real)}",
            {"rules": [{k: r.get(k) for k in ("name", "rule_type", "approvals_required", "protected_branches")} for r in rules]},
            "" if real else "Sem regra no projeto; valide se uma APPROVAL POLICY (Ultimate) cobre o projeto (check P-10).")

    # --- P-06 protected branches
    pbs = safe(lambda: gl.get_all(f"/projects/{pid}/protected_branches", label=f"project_{pid}_protbranches"), "P-06", s, "protected_branches")
    if pbs is not None:
        db = next((b for b in pbs if b["name"] == branch or (b["name"].endswith("*") and branch.startswith(b["name"][:-1]))), None)
        if not db:
            add("P-06", FAIL, s, f"Branch default '{branch}' NAO esta protegida", {"protected": [b["name"] for b in pbs]},
                "POST /projects/:id/protected_branches name=<branch> push_access_level=0 merge_access_level=40 allow_force_push=false")
        else:
            push, merge = lv(db.get("push_access_levels")), lv(db.get("merge_access_levels"))
            bad = []
            if any(x in ("Developer",) for x in push) or push == []:
                bad.append(f"push={push or 'vazio'} (deveria ser 'No one')")
            if "Developer" in merge:
                bad.append(f"merge={merge}")
            if db.get("allow_force_push"):
                bad.append("force-push permitido")
            if not db.get("code_owner_approval_required"):
                bad.append("Code Owner approval nao exigido")
            evb = {"name": db["name"], "push": push, "merge": merge, "allow_force_push": db.get("allow_force_push"),
                   "code_owner_approval_required": db.get("code_owner_approval_required")}
            add("P-06", FAIL if any("push" in b or "force" in b for b in bad) else (WARN if bad else PASS), s,
                f"Branch '{db['name']}': " + ("; ".join(bad) if bad else "protecao adequada"), evb,
                "" if not bad else "Settings > Repository > Protected branches: push=No one, merge=grupo de release, sem force push, Code Owners.")

    # --- P-07 protected tags
    pts = safe(lambda: gl.get_all(f"/projects/{pid}/protected_tags", label=f"project_{pid}_prottags"), "P-07", s, "protected_tags")
    if pts is not None:
        add("P-07", PASS if pts else WARN, s, f"Tags protegidas: {len(pts)}",
            {"tags": [{"name": t["name"], "create": lv(t.get("create_access_levels"))} for t in pts]},
            "" if pts else "Proteger tags de release (ex.: v*) com 'Allowed to create' = grupo de release.")

    # --- P-08 ambientes de producao
    envs = safe(lambda: gl.get_all(f"/projects/{pid}/environments", label=f"project_{pid}_envs"), "P-08", s, "environments")
    pes = safe(lambda: gl.get_all(f"/projects/{pid}/protected_environments", label=f"project_{pid}_protenvs"), "P-08", s, "protected_environments")
    pe_by_name = {e["name"]: e for e in (pes or [])}
    for e in envs or []:
        name = e["name"]
        if not re.search(args.prod_env_regex, name, re.I):
            continue
        pe = pe_by_name.get(name)
        if not pe:
            add("P-08", FAIL, s, f"Ambiente '{name}' (producao) NAO esta protegido", {"environment": name},
                "POST /projects/:id/protected_environments (deploy_access_levels + approval_rules). Ver relatorio, secao 5.")
            continue
        deploy = lv(pe.get("deploy_access_levels"))
        n_appr = pe.get("required_approval_count", 0)
        rules_ = pe.get("approval_rules") or []
        bad = []
        if "Developer" in deploy:
            bad.append("Developer pode fazer deploy")
        if not n_appr and not rules_:
            bad.append("sem deployment approvals")
        add("P-08", FAIL if bad else PASS, s, f"Ambiente '{name}': deploy={deploy}; approvals={n_appr or len(rules_)}"
            + (" -> " + "; ".join(bad) if bad else ""),
            {"deploy": deploy, "required_approval_count": n_appr, "approval_rules": rules_},
            "" if not bad else "Restringir 'Allowed to deploy' a um grupo e configurar approval_rules (grupo diferente do deployer).")

    # --- P-09 runners habilitados
    if p.get("shared_runners_enabled"):
        add("P-09", WARN, s, "Instance runners habilitados no projeto", {"shared_runners_enabled": True},
            "Desabilitar instance runners e usar group runners protegidos.")
    for r in safe(lambda: gl.get_all(f"/projects/{pid}/runners", label=f"project_{pid}_runners"), "R-00", s, "project runners") or []:
        audit_runner(gl, r["id"], args)

    # --- P-10 policies
    d = safe(lambda: gl.graphql(POLICY_GQL_PROJECT, {"p": path}, f"project_{pid}_policies"), "P-10", s, "GraphQL policies")
    if d and d.get("project"):
        pj = d["project"]
        pep = [x for x in pj["pipelineExecutionPolicies"]["nodes"] if x.get("enabled")]
        apr = [x for x in pj["approvalPolicies"]["nodes"] if x.get("enabled")]
        add("P-10a", PASS if pep else WARN, s, f"PEP ativas (diretas+herdadas): {[x['name'] for x in pep]}",
            {"pep": [x["name"] for x in pep]}, "" if pep else "Aplicar PEP via grupo (policy_scope).")
        add("P-10b", PASS if apr else WARN, s, f"Approval policies ativas: {[x['name'] for x in apr]}",
            {"approval": [x["name"] for x in apr]}, "" if apr else "Aplicar approval policy (any_merge_request) via grupo.")
        yamls = " ".join(x.get("yaml", "") for x in pep)
        if pep:
            skip = re.search(r"skip_ci:\s*\n?\s*allowed:\s*true", yamls)
            add("P-10c", WARN if skip else PASS, s, "PEP permite skip_ci para todos" if skip else "PEP bloqueia skip_ci (default) ou usa allowlist",
                {}, "Use skip_ci.allowed=false + allowlist de users (break-glass)." if skip else "")
            strat = re.findall(r"pipeline_config_strategy:\s*(\w+)", yamls)
            if "inject_ci" in strat:
                add("P-10d", WARN, s, "PEP usa 'inject_ci' (deprecated desde 17.9)", {"strategies": strat}, "Migrar para inject_policy.")

    # --- P-11 trilha de break-glass
    if args.break_glass_env:
        dep = safe(lambda: gl.get(f"/projects/{pid}/deployments",
                                  {"environment": args.break_glass_env, "order_by": "created_at", "sort": "desc", "per_page": 20},
                                  label=f"project_{pid}_breakglass_deployments"), "P-11", s, "deployments")
        if dep:
            add("P-11", INFO, s, f"Deploys no ambiente break-glass '{args.break_glass_env}' (ultimos {len(dep)})",
                {"deployments": [{"id": d_["id"], "status": d_["status"], "created_at": d_["created_at"],
                                  "user": (d_.get("user") or {}).get("username"), "ref": d_.get("ref")} for d_ in dep]},
                "Cada deploy break-glass precisa de ticket e revisao pos-incidente.")


# --------------------------------------------------------------------------- #
# Saida
# --------------------------------------------------------------------------- #
def report(out: Path, fail_on):
    FINDINGS.sort(key=lambda f: (ORDER[f.status], f.scope, f.check))
    tty = sys.stdout.isatty()
    for f in FINDINGS:
        c, r = (COLORS[f.status], "\033[0m") if tty else ("", "")
        print(f"{c}[{f.status:<4}]{r} {f.check:<6} {f.scope:<45} {f.message}")
        if f.remediation and f.status in (FAIL, WARN):
            print(f"         -> {f.remediation}")
    counts = {k: sum(1 for f in FINDINGS if f.status == k) for k in (FAIL, WARN, PASS, INFO, SKIP)}
    print("\nResumo:", ", ".join(f"{k}={v}" for k, v in counts.items()))
    out.mkdir(parents=True, exist_ok=True)
    (out / "findings.json").write_text(json.dumps([asdict(f) for f in FINDINGS], indent=2, ensure_ascii=False), encoding="utf-8")
    with open(out / "findings.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["status", "check", "scope", "message", "remediation"])
        for f in FINDINGS:
            w.writerow([f.status, f.check, f.scope, f.message, f.remediation])
    print(f"Evidencias: {out}/findings.json, findings.csv, raw/ (respostas brutas da API)")
    if fail_on:
        levels = {"FAIL": [FAIL], "WARN": [FAIL, WARN]}[fail_on]
        if any(f.status in levels for f in FINDINGS):
            sys.exit(2)


def main():
    ap = argparse.ArgumentParser(description="Auditoria somente-leitura de hardening de esteiras GitLab")
    ap.add_argument("--url", default=os.getenv("GITLAB_URL"), help="URL base (env GITLAB_URL)")
    ap.add_argument("--token", default=os.getenv("GITLAB_TOKEN"), help="PAT read_api (env GITLAB_TOKEN)")
    ap.add_argument("--insecure", action="store_true",
                    default=os.getenv("GITLAB_INSECURE", "").lower() in ("1", "true", "yes"),
                    help="NAO validar TLS (cert autoassinado) e silenciar warnings")
    ap.add_argument("--ca-bundle", default=os.getenv("GITLAB_CA_BUNDLE"), help="CA interna (alternativa ao --insecure)")
    ap.add_argument("--group", action="append", default=[], help="grupo (id ou path); inclui subgrupos. Repetivel")
    ap.add_argument("--project", action="append", default=[], help="projeto (id ou path). Repetivel")
    ap.add_argument("--all-projects", action="store_true", help="todos os projetos visiveis ao token (admin = todos)")
    ap.add_argument("--skip-instance", action="store_true", help="pular checks de instancia/runners (admin)")
    ap.add_argument("--max-projects", type=int, default=500)
    ap.add_argument("--prod-env-regex", default=r"^(prod|production|prd|live)([-_/].*)?$")
    ap.add_argument("--prod-tag-regex", default=r"prod|prd|live")
    ap.add_argument("--break-glass-env", default="production-break-glass")
    ap.add_argument("--out", default=f"./audit-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}")
    ap.add_argument("--fail-on", choices=["FAIL", "WARN"], help="exit code 2 se houver achados nesse nivel (uso em CI)")
    args = ap.parse_args()

    if not args.url or not args.token:
        sys.exit("Informe --url/--token (ou GITLAB_URL/GITLAB_TOKEN).")
    out = Path(args.out)
    raw = out / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    gl = GitLab(args.url, args.token, args.insecure, args.ca_bundle, raw_dir=raw)
    if args.insecure:
        print("[!] TLS NAO verificado (--insecure). Use apenas na sua rede interna.", file=sys.stderr)

    me = safe(lambda: gl.get("/user"), "A-00", "instance", "GET /user")
    if me:
        add("A-00", INFO, "instance", f"Autenticado como {me.get('username')} (admin={me.get('is_admin')})",
            {"username": me.get("username"), "is_admin": me.get("is_admin")})

    if not args.skip_instance:
        audit_instance(gl, args)

    projects: dict[int, dict] = {}
    for g in args.group:
        grp = safe(lambda g=g: gl.get(f"/groups/{enc(g)}"), "G-00", f"group:{g}", "GET group")
        if not grp:
            continue
        audit_group(gl, grp, args)
        subs = safe(lambda: gl.get_all(f"/groups/{grp['id']}/descendant_groups", label=f"group_{grp['id']}_subgroups"),
                    "G-00", f"group:{g}", "subgrupos") or []
        for sg in subs:
            audit_group(gl, sg, args)
        for pr in safe(lambda: gl.get_all(f"/groups/{grp['id']}/projects",
                                          {"include_subgroups": "true", "archived": "false"},
                                          label=f"group_{grp['id']}_projects"), "G-00", f"group:{g}", "projetos") or []:
            projects[pr["id"]] = pr
    for pj in args.project:
        pr = safe(lambda pj=pj: gl.get(f"/projects/{enc(pj)}"), "P-00", f"project:{pj}", "GET project")
        if pr:
            projects[pr["id"]] = pr
    if args.all_projects:
        for pr in safe(lambda: gl.get_all("/projects", {"archived": "false"}, label="all_projects", limit=args.max_projects),
                       "P-00", "instance", "listar projetos") or []:
            projects[pr["id"]] = pr

    for i, pr in enumerate(list(projects.values())[: args.max_projects], 1):
        print(f"[{i}/{len(projects)}] {pr['path_with_namespace']}", file=sys.stderr)
        audit_project(gl, pr, args)

    report(out, args.fail_on)


if __name__ == "__main__":
    main()
