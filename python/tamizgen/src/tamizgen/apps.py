"""Traffic templates: what the endpoints of common applications receive.

A template builds one cluster: one to three requests to the same endpoint with
different ids and values, as an operator would see it. `about` describes the
fields that carry unusual but legitimate values; the oracle uses it to write
the rationale. Whole applications belong to one split (ADR 0009).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from random import Random
from typing import Any

from tamizgen import values as v
from tamizgen.request import BROWSERS, Request

SPLITS: dict[str, str] = {
    # test: only used for TamizBench
    "patient-portal": "test",
    "git-forge": "test",
    "survey-builder": "test",
    "medical-viewer": "test",
    "low-code": "test",
    "graphql-shop": "test",
    "booking": "test",
    "log-search": "test",
    # validation
    "team-chat": "val",
    "learning": "val",
    "municipal-forms": "val",
}


def split_of(app: str) -> str:
    return SPLITS.get(app, "train")


@dataclass(frozen=True)
class Template:
    app: str
    name: str
    method: str
    path: str  # {id}, {uuid} and {slug} are filled per request
    kind: str
    make: Callable[[Random], dict[str, Any]]  # query, body, cookies, headers
    about: dict[str, str] = field(default_factory=dict[str, str])

    @property
    def id(self) -> str:
        return f"{self.app}/{self.name}"

    def cluster(self, r: Random) -> list[Request]:
        host = f"{self.app}.example"
        agent = r.choice(BROWSERS)
        # One kind of value per cluster: the same endpoint used the same way.
        varies = "{" in self.path
        n = r.choice([2, 3]) if varies else r.choice([1, 1, 2])
        state = r.getrandbits(32)
        out: list[Request] = []
        for i in range(n):
            q = Random(state + (i if i else 0))
            parts = self.make(q)
            path = (
                self.path.replace("{id}", str(r.randint(100, 99999)))
                .replace("{uuid}", v.uuid(r))
                .replace("{slug}", f"{r.choice(v.THINGS)}-{r.randint(1, 99)}")
            )
            out.append(
                Request(
                    method=self.method,
                    path=path,
                    host=host,
                    kind=self.kind,
                    agent=agent,
                    query=parts.get("query", {}),
                    body=parts.get("body"),
                    cookies=parts.get("cookies", {}),
                    headers=parts.get("headers", {}),
                )
            )
        return out


TEMPLATES: list[Template] = []


def t(
    app: str,
    name: str,
    method: str,
    path: str,
    kind: str,
    make: Callable[[Random], dict[str, Any]],
    /,
    **about: str,
) -> None:
    TEMPLATES.append(Template(app, name, method, path, kind, make, about))


def soap(op: str, fields: dict[str, Any]) -> dict[str, Any]:
    ns = 'xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"'
    return {f"soap:Envelope {ns}": {"soap:Body": {op: fields}}}


# --- blog-cms -------------------------------------------------------------
t("blog-cms", "save-post", "POST", "/wp-json/wp/v2/posts/{id}", "json",
  lambda r: {"body": {"title": v.sentence(r), "content": v.rich_html(r), "status": "draft"}},
  content="the HTML body of an article written in the editor", title="the article title")
t("blog-cms", "comment", "POST", "/wp-comments-post.php", "form",
  lambda r: {"body": {"comment": v.paragraph(r, 2), "author": v.name(r), "url": v.url(r), "comment_post_ID": str(r.randint(1, 999))}},
  comment="a reader comment in free text", url="the commenter's website", author="the commenter's name")
t("blog-cms", "tutorial", "POST", "/admin/articles", "multipart",
  lambda r: {"body": {"title": v.sentence(r), "body": v.markdown(r) + v.code(r)}},
  body="a tutorial with code samples")
t("blog-cms", "theme-css", "PUT", "/wp-json/wp/v2/global-styles/{id}", "json",
  lambda r: {"body": {"css": f".{r.choice(v.THINGS)}::before {{ content: '\\201C'; background: url('{v.url(r)}.svg'); }}"}},
  css="custom CSS of the theme")
# --- helpdesk -------------------------------------------------------------
t("helpdesk", "new-ticket", "POST", "/api/v2/tickets.json", "json",
  lambda r: {"body": {"ticket": {"subject": v.sentence(r), "comment": {"body": v.paragraph(r) + "\n" + r.choice([v.shell(r), v.sql(r), v.code(r)])}, "priority": "normal"}}},
  body="the description of a support ticket, with commands or code the customer pasted", subject="the ticket subject")
t("helpdesk", "reply", "POST", "/tickets/{id}/replies", "form",
  lambda r: {"body": {"message": v.paragraph(r, 3), "status": "open", "csrf": v.token(r)}},
  message="an agent reply in free text")
t("helpdesk", "search", "GET", "/search", "",
  lambda r: {"query": {"q": v.sentence(r), "sort": "relevance"}}, q="a search in natural language")
t("helpdesk", "macro", "PUT", "/api/v2/macros/{id}.json", "json",
  lambda r: {"body": {"macro": {"title": r.choice(v.THINGS), "actions": [{"field": "status", "value": "solved"}, {"field": "comment_value", "value": v.expression(r)}]}}},
  value="a reply macro with template placeholders")
# --- ecommerce ------------------------------------------------------------
t("ecommerce", "checkout", "POST", "/checkout/address", "form",
  lambda r: {"body": {"first_name": r.choice(v.FIRST), "last_name": r.choice(v.LAST), "city": r.choice(v.PLACES), "notes": v.sentence(r)}},
  last_name="a surname with an apostrophe", notes="delivery notes")
t("ecommerce", "return-url", "GET", "/account/login", "",
  lambda r: {"query": {"return_url": v.url(r), "utm_source": "newsletter"}}, return_url="the page to return to after login")
t("ecommerce", "product-save", "POST", "/admin/products/{id}", "form",
  lambda r: {"body": {"product[name]": r.choice(v.THINGS), "product[description]": v.rich_html(r), "product[sku]": v.token(r, 8)}},
  **{"product[description]": "the HTML description of a product"})
t("ecommerce", "browse", "GET", "/catalog/{slug}", "",
  lambda r: {"query": {"page": str(r.randint(1, 9))}, "cookies": {"_ga_4K": v.ga_cookie(r), "OptanonConsent": v.consent_cookie(r), "mp_track": v.json_cookie(r)}},
  mp_track="a product analytics cookie with JSON", OptanonConsent="a cookie consent record", _ga_4K="a web analytics session cookie")
t("ecommerce", "review", "POST", "/api/reviews", "json",
  lambda r: {"body": {"rating": r.randint(1, 5), "text": v.paragraph(r, 2), "nickname": v.name(r)}}, text="a product review in free text")
# --- webmail --------------------------------------------------------------
t("webmail", "send", "POST", "/mail/send", "multipart",
  lambda r: {"body": {"to": f"{r.choice(v.FIRST).lower()}@mail.example", "subject": v.sentence(r), "html": v.rich_html(r)}},
  html="the HTML body of an email", subject="an email subject")
t("webmail", "draft", "PUT", "/api/drafts/{uuid}", "json",
  lambda r: {"body": {"subject": v.sentence(r), "parts": [{"type": "text/html", "content": v.rich_html(r)}, {"type": "text/plain", "content": v.paragraph(r)}]}},
  content="the body of an email draft")
t("webmail", "filter", "POST", "/api/filters", "json",
  lambda r: {"body": {"name": r.choice(v.THINGS), "match": {"header": "Subject", "pattern": v.regex(r)}, "action": "move"}},
  pattern="a regular expression of a mail filter")
# --- wiki -----------------------------------------------------------------
t("wiki", "edit", "POST", "/index.php", "form",
  lambda r: {"query": {"title": r.choice(v.THINGS).title(), "action": "submit"}, "body": {"wpTextbox1": f"== {r.choice(v.THINGS)} ==\n{v.paragraph(r)}\n<syntaxhighlight lang=\"bash\">\n{v.shell(r)}\n</syntaxhighlight>", "wpSummary": v.sentence(r), "wpEditToken": v.hexid(r) + "+\\"}},
  wpTextbox1="the wikitext of a page with code samples", wpSummary="the edit summary", wpEditToken="the edit token of the wiki")
t("wiki", "page-api", "PUT", "/rest/api/content/{id}", "json",
  lambda r: {"body": {"title": v.sentence(r), "body": {"storage": {"value": v.rich_html(r) + f"<code>{v.sql(r)}</code>", "representation": "storage"}}}},
  value="the storage format of a wiki page")
# --- bi-analytics ---------------------------------------------------------
t("bi-analytics", "run-query", "POST", "/api/v1/sqllab/execute/", "json",
  lambda r: {"body": {"database_id": r.randint(1, 9), "sql": v.sql(r), "tab": "Untitled Query"}}, sql="a SQL query an analyst runs in the SQL editor")
t("bi-analytics", "dataset", "POST", "/api/dataset", "json",
  lambda r: {"body": {"dataset_query": {"type": "native", "native": {"query": v.sql(r)}}, "parameters": []}}, query="the native SQL of a saved question")
t("bi-analytics", "metric", "PUT", "/api/v1/dataset/{id}", "json",
  lambda r: {"body": {"metrics": [{"metric_name": "count", "expression": "COUNT(*)"}, {"metric_name": r.choice(v.THINGS), "expression": f"SUM(CASE WHEN status = '{r.choice(v.THINGS)}' THEN 1 ELSE 0 END)"}]}},
  expression="the SQL expression of a metric")
t("bi-analytics", "filter-url", "GET", "/dashboards/{id}", "",
  lambda r: {"query": {"native_filters": f"(f1:(col:region,op:IN,val:!('{r.choice(v.PLACES)}','{r.choice(v.PLACES)}')))"}}, native_filters="the dashboard filter state in the URL")
# --- ci-devops ------------------------------------------------------------
t("ci-devops", "pipeline", "POST", "/api/projects/{id}/pipelines", "json",
  lambda r: {"body": {"ref": "main", "steps": [{"name": "setup", "run": "make deps"}, {"name": "build", "run": v.shell(r)}]}}, run="a shell command of a build step")
t("ci-devops", "job-config", "POST", "/job/{slug}/configSubmit", "form",
  lambda r: {"body": {"command": "#!/bin/bash\n" + v.shell(r) + "\n" + v.shell(r), "description": v.sentence(r)}}, command="the build script of a job")
t("ci-devops", "env", "PATCH", "/api/apps/{uuid}/env", "json",
  lambda r: {"body": {"DATABASE_URL": f"postgres://app:{v.token(r, 12)}@db.internal.example:5432/app", "HOOK_URL": v.url(r)}}, DATABASE_URL="a database connection string", HOOK_URL="a webhook address")
# --- erp-webforms ---------------------------------------------------------
t("erp-webforms", "postback", "POST", "/Orders/Edit.aspx", "form",
  lambda r: {"body": {"__VIEWSTATE": v.b64(r, 240), "__EVENTVALIDATION": v.b64(r, 90), "ctl00$Main$txtNotes": v.paragraph(r, 2), "ctl00$Main$txtSupplier": v.name(r), "__EVENTTARGET": "ctl00$Main$btnSave"}},
  **{"ctl00$Main$txtNotes": "order notes in free text", "__VIEWSTATE": "the ASP.NET view state", "ctl00$Main$txtSupplier": "a supplier name"})
t("erp-webforms", "grid", "GET", "/Reports/Grid.aspx", "",
  lambda r: {"query": {"filter": f"[Status] = 'Open' AND [Amount] > {r.randint(10, 999)}", "sort": "Date desc"}}, filter="the filter expression of a report grid")
# --- crm ------------------------------------------------------------------
t("crm", "contact", "PATCH", "/api/contacts/{id}", "json",
  lambda r: {"body": {"name": v.name(r), "company": f"{r.choice(v.LAST)} & Sons", "notes": v.paragraph(r)}}, notes="notes about a customer", name="a customer name")
t("crm", "email-template", "POST", "/api/templates", "json",
  lambda r: {"body": {"name": r.choice(v.THINGS), "html": f"<p>Hi {v.expression(r)}</p>{v.rich_html(r)}"}}, html="an email template with placeholders")
t("crm", "webhook", "POST", "/settings/webhooks", "form",
  lambda r: {"body": {"target_url": v.url(r), "event": "deal.updated"}}, target_url="the address of a webhook")
# --- hr-portal ------------------------------------------------------------
t("hr-portal", "application", "POST", "/careers/apply", "multipart",
  lambda r: {"body": {"full_name": v.name(r), "cover_letter": v.paragraph(r, 4), "portfolio": v.url(r)}}, cover_letter="a cover letter", portfolio="a portfolio link", full_name="an applicant name")
t("hr-portal", "leave", "DELETE", "/api/leave-requests/{id}", "", lambda r: {})
# --- forum ----------------------------------------------------------------
t("forum", "post", "POST", "/posts", "form",
  lambda r: {"body": {"raw": v.markdown(r) + "\n" + v.code(r), "topic_id": str(r.randint(1, 9999)), "archetype": "regular"}}, raw="a forum post with code samples")
t("forum", "poll", "PUT", "/polls/vote", "form",
  lambda r: {"body": {"options[]": v.hexid(r), "poll_name": "poll"}})
# --- banking --------------------------------------------------------------
t("banking", "transfer", "POST", "/api/transfers", "json",
  lambda r: {"body": {"beneficiary": {"name": v.name(r), "iban": "GB" + str(r.randint(10**19, 10**20))}, "concept": v.sentence(r)}}, concept="the concept of a transfer", name="the beneficiary name")
t("banking", "saml", "POST", "/saml/acs", "form",
  lambda r: {"body": {"SAMLResponse": v.b64(r, 700), "RelayState": v.url(r)}}, SAMLResponse="a base64 SAML assertion", RelayState="the page to return to after single sign-on")
# --- documents ------------------------------------------------------------
t("documents", "rename", "PATCH", "/api/files/{uuid}", "json",
  lambda r: {"body": {"name": f"{r.choice(v.THINGS)} ({r.choice(v.FIRST)}'s copy) #{r.randint(1, 9)}.docx", "path": f"/shared/../{r.choice(v.THINGS)}"}}, name="a file name", path="a relative folder")
t("documents", "download", "GET", "/files/download", "",
  lambda r: {"query": {"path": f"/home/{r.choice(v.FIRST).lower()}/.config/{r.choice(v.THINGS)}.json", "sig": v.b64(r, 32)}}, path="the path of a user file", sig="a URL signature")
t("documents", "move", "PUT", "/api/files/{uuid}/parent", "json", lambda r: {"body": {"parent": v.uuid(r)}})
# --- identity-provider ----------------------------------------------------
t("identity-provider", "authorize", "GET", "/realms/main/protocol/openid-connect/auth", "",
  lambda r: {"query": {"client_id": r.choice(v.THINGS), "redirect_uri": v.url(r) + "/callback", "scope": "openid profile email", "response_type": "code", "state": v.token(r), "nonce": v.token(r)}}, redirect_uri="the OAuth callback URL of a client")
t("identity-provider", "token", "POST", "/realms/main/protocol/openid-connect/token", "form",
  lambda r: {"body": {"grant_type": "authorization_code", "code": v.uuid(r), "redirect_uri": v.url(r) + "/callback", "client_id": "web"}}, redirect_uri="the OAuth callback URL of a client")
t("identity-provider", "client", "PUT", "/admin/realms/main/clients/{uuid}", "json",
  lambda r: {"body": {"clientId": "web", "redirectUris": [v.url(r) + "/*", v.url(r) + "/silent.html"], "webOrigins": ["+"]}}, redirectUris="the registered callback URLs of a client")
# --- soap-billing ---------------------------------------------------------
t("soap-billing", "invoice", "POST", "/services/InvoiceService.svc", "xml",
  lambda r: {"body": soap("CreateInvoice", {"Customer": v.name(r), "Remarks": v.paragraph(r, 2)}), "headers": {"SOAPAction": '"CreateInvoice"'}}, XML="free text remarks inside a SOAP message")
t("soap-billing", "report", "POST", "/services/ReportService.asmx", "xml",
  lambda r: {"body": soap("RunReport", {"Filter": f"Status = 'Open' or Amount > {r.randint(1, 900)}", "Query": v.sql(r)}), "headers": {"SOAPAction": '"RunReport"'}}, XML="a report query inside a SOAP message")
# --- monitoring -----------------------------------------------------------
t("monitoring", "query", "GET", "/api/v1/query_range", "",
  lambda r: {"query": {"query": v.expression(r), "start": "1766400000", "step": "15"}}, query="a metrics query expression")
t("monitoring", "ds-query", "POST", "/api/ds/query", "json",
  lambda r: {"body": {"queries": [{"refId": "A", "expr": "up"}, {"refId": "B", "expr": v.expression(r)}, {"refId": "C", "rawSql": v.sql(r)}], "from": "now-6h"}}, expr="a metrics query expression", rawSql="the SQL of a dashboard panel")
t("monitoring", "alert", "PUT", "/api/alerts/{id}", "json",
  lambda r: {"body": {"name": r.choice(v.THINGS), "message": f"{{{{ $labels.instance }}}} is down: {v.sentence(r)}", "runbook": v.url(r)}}, message="an alert message template", runbook="a runbook link")
# === validation ===
t("team-chat", "message", "POST", "/api/v4/posts", "json",
  lambda r: {"body": {"channel_id": v.hexid(r, 26), "message": r.choice([v.markdown(r), v.paragraph(r, 2), v.code(r)])}}, message="a chat message")
t("team-chat", "slash", "POST", "/api/v4/commands/execute", "json",
  lambda r: {"body": {"command": f"/remind me \"{v.sentence(r)}\" at 10:00", "channel_id": v.hexid(r, 26)}}, command="a chat command")
t("team-chat", "react", "DELETE", "/api/v4/users/{id}/reactions", "", lambda r: {})
t("team-chat", "preview", "GET", "/api/v4/links/preview", "", lambda r: {"query": {"url": v.url(r)}}, url="a link to preview")
t("learning", "essay", "POST", "/mod/assign/submit.php", "form",
  lambda r: {"body": {"onlinetext_editor[text]": v.rich_html(r) + v.paragraph(r), "sesskey": v.token(r, 10)}}, **{"onlinetext_editor[text]": "the text a student submits"})
t("learning", "quiz", "PUT", "/api/quizzes/{id}/questions", "json",
  lambda r: {"body": {"questions": [{"stem": v.sentence(r), "answer": v.sql(r)}, {"stem": v.sentence(r), "answer": v.code(r)}]}}, answer="the answer of a programming quiz", stem="a quiz question")
t("municipal-forms", "complaint", "POST", "/tramites/reclamo", "multipart",
  lambda r: {"body": {"nombre": v.name(r), "detalle": v.paragraph(r, 3), "zona": r.choice(v.PLACES)}}, detalle="the description of a complaint", nombre="a citizen name")
t("municipal-forms", "pay", "GET", "/pagos/retorno", "", lambda r: {"query": {"urlOk": v.url(r), "id": str(r.randint(1, 9999))}}, urlOk="the return page of a payment")
# === test: TamizBench ===
t("patient-portal", "message", "POST", "/api/messages", "json",
  lambda r: {"body": {"to": "care-team", "subject": v.sentence(r), "text": v.paragraph(r)}}, text="a message from a patient", subject="the message subject")
t("patient-portal", "intake", "POST", "/intake/{id}", "form",
  lambda r: {"body": {"surname": r.choice(v.LAST), "symptoms": v.paragraph(r, 2), "allergies": "penicillin; aspirin"}}, symptoms="symptoms in free text", surname="a surname with an apostrophe")
t("patient-portal", "hl7", "POST", "/services/hl7", "xml",
  lambda r: {"body": soap("SubmitDocument", {"Patient": v.name(r), "Note": v.paragraph(r, 2)}), "headers": {"SOAPAction": '"SubmitDocument"'}}, XML="a clinical note inside a SOAP message")
t("patient-portal", "consent", "PUT", "/api/patients/{uuid}/consent", "json", lambda r: {"body": {"accepted": True, "version": "3"}})
t("medical-viewer", "launch", "GET", "/viewer", "",
  lambda r: {"query": {"url": v.url(r, "pacs.hospital.example") + "/metadata", "StudyInstanceUIDs": f"1.2.840.{r.randint(10**5, 10**8)}.{r.randint(1, 99)}"}}, url="the metadata address of a study")
t("medical-viewer", "report", "PUT", "/api/studies/{id}/report", "json",
  lambda r: {"body": {"sections": [{"title": "Findings", "html": v.rich_html(r)}, {"title": "Impression", "html": f"<p>Size < {r.randint(2, 30)} mm; can't exclude recurrence.</p>"}]}}, html="a section of a radiology report")
t("medical-viewer", "annotations", "PATCH", "/api/studies/{uuid}/annotations", "json",
  lambda r: {"body": {"label": v.sentence(r), "points": [r.randint(1, 512), r.randint(1, 512)]}}, label="the label of an annotation")
t("git-forge", "issue", "POST", "/api/v4/projects/{id}/issues", "json",
  lambda r: {"body": {"title": v.sentence(r), "description": v.markdown(r) + "\n" + v.shell(r)}}, description="an issue with commands and code", title="the issue title")
t("git-forge", "commit", "PUT", "/api/v4/projects/{id}/repository/files/README.md", "json",
  lambda r: {"body": {"branch": "main", "content": v.code(r) + "\n" + v.shell(r), "commit_message": v.sentence(r)}}, content="the content of a source file", commit_message="a commit message")
t("git-forge", "code-search", "GET", "/search", "", lambda r: {"query": {"search": v.code(r), "scope": "blobs"}}, search="a search for source code")
t("git-forge", "branch-delete", "DELETE", "/api/v4/projects/{id}/repository/merged_branches", "", lambda r: {})
t("survey-builder", "question", "POST", "/api/surveys/{id}/questions", "json",
  lambda r: {"body": {"text": v.sentence(r), "validation": {"regex": v.regex(r)}, "options": [{"label": "Yes"}, {"label": v.sentence(r)}]}}, regex="the validation pattern of an answer", text="a survey question", label="an answer option")
t("survey-builder", "answer", "POST", "/s/{slug}", "form",
  lambda r: {"body": {"q1": v.paragraph(r, 2), "q2": v.name(r), "q3": str(r.randint(1, 5))}}, q1="an open answer", q2="the name of the respondent")
t("survey-builder", "logic", "PUT", "/api/surveys/{id}/logic", "json",
  lambda r: {"body": {"rules": [{"when": v.expression(r), "goto": "end"}]}}, when="a condition of the survey logic")
t("low-code", "component", "POST", "/api/apps/{uuid}/components", "json",
  lambda r: {"body": {"type": "button", "onClick": v.code(r), "label": v.expression(r)}}, onClick="the script of a component", label="a label with a binding")
t("low-code", "db-query", "POST", "/api/query/run", "json",
  lambda r: {"body": {"name": r.choice(v.THINGS), "statement": v.sql(r), "params": {"id": r.randint(1, 99)}}}, statement="the SQL of an internal tool")
t("low-code", "workflow", "PUT", "/api/workflows/{id}", "json",
  lambda r: {"body": {"nodes": [{"type": "http", "url": v.url(r)}, {"type": "code", "script": v.code(r)}, {"type": "shell", "script": v.shell(r)}]}}, script="the script of a workflow node", url="the address an HTTP node calls")
t("graphql-shop", "search", "POST", "/graphql", "json",
  lambda r: {"body": {"operationName": "Search", "query": "query Search($q: String!, $first: Int) { products(filter: $q, first: $first) { edges { node { id name price } } } }", "variables": {"q": v.sentence(r), "first": 20}}}, query="a GraphQL query document", q="a product search")
t("graphql-shop", "review", "POST", "/graphql", "json",
  lambda r: {"body": {"operationName": "AddReview", "query": "mutation AddReview($input: ReviewInput!) { addReview(input: $input) { id } }", "variables": {"input": {"text": v.paragraph(r, 2), "author": v.name(r)}}}}, text="a product review", author="a reviewer name", query="a GraphQL mutation document")
t("graphql-shop", "landing", "GET", "/", "",
  lambda r: {"query": {"next": v.url(r)}, "cookies": {"analytics": v.json_cookie(r), "consent": v.consent_cookie(r)}}, analytics="an analytics cookie with JSON", next="the page to open next", consent="a cookie consent record")
t("booking", "reserve", "POST", "/reservations", "form",
  lambda r: {"body": {"guest": v.name(r), "requests": v.paragraph(r, 2), "arrival": v.date(r)}}, requests="special requests of a guest", guest="a guest name")
t("booking", "cancel", "DELETE", "/api/reservations/{id}", "", lambda r: {})
t("booking", "sso", "GET", "/login/callback", "",
  lambda r: {"query": {"iss": v.url(r, "accounts.idp.example"), "code": v.token(r, 40), "state": v.b64(r, 30)}}, iss="the issuer of the identity provider", state="the OAuth state")
t("booking", "partner", "POST", "/api/partners/{id}/feeds", "form",
  lambda r: {"body": {"feed_url": v.url(r), "mapping": v.expression(r)}}, feed_url="the address of a partner feed", mapping="a field mapping expression")
t("log-search", "search", "POST", "/api/logs/_search", "json",
  lambda r: {"body": {"query": {"query_string": {"query": f"message:/{r.choice(v.THINGS)}.*(error|fail)/ AND path:\"/var/log/{r.choice(v.THINGS)}.log\""}}, "size": 50}}, query="a log search expression")
t("log-search", "saved", "PUT", "/api/searches/{uuid}", "json",
  lambda r: {"body": {"title": v.sentence(r), "samples": [v.shell(r), f"GET /etc/{r.choice(v.THINGS)}.conf 404"]}}, samples="log lines saved as samples", title="the title of a saved search")
