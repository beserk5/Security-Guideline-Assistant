import re
from math import log
from pathlib import Path

import streamlit as st

K = 3
NEG = r"\b(?:no|not|never|without|dont|stop|avoid|disable\w*|remove\w*|turn off)\b"
FIXW = r"\b(?:block\w*|reject\w*|ban\w*|disallow\w*|forbid\w*|prevent\w*|validat\w*|check\w*|filter\w*|restrict\w*|sanitiz\w*|limit\w*)\b"
STOP = set("the and are for how what when where which who why should can does did use not you our any with that this from have has will into its but all only must never every".split())
SCHED = r"(?:(?:every|each|per) (?:\d+ )?(?:days?|weeks?|months?|years?|time|login)|regularly|periodic\w*|monthly|weekly|annually|quarterly)"
CHG = r"(?:chang\w+|rotat\w+|reset\w*|expir\w+|renew\w*)"
WS = r"\W+(?:\w+\W+){0,3}"

kc = lambda p: re.compile(r"\b(?:" + p + r")\b", re.I)
pc = lambda p: re.compile(r"\b(?:" + p + ")", re.I)

RAW = {
    "OWASP A01": (
        r"access control|permissions?|authori[sz]\w+|user roles?|client roles?|deny access|record id|idor|admin",
        r"trust\w* (?:the )?(?:client|browser)|client[- ]side (?:checks?|only|permissions?|auth\w*)|(?:no|skip\w*|without|missing) (?:an? )?(?:permission|authori[sz]ation|access)(?: checks?)?|(?:role|id|user ?id|is_?admin)\w* (?:from|in|sent by) (?:the )?(?:client|cookie|url|request|form|query)|allow all by default",
        r"server[- ]side (?:checks?|permissions?|authori[sz]ation|validation)|server (?:checks?|verif\w+|enforces?) (?:\w+ )?(?:permissions?|access|roles?)|deny(?: access)? by default|check\w* permissions? on the server|least privilege",
        "Deny by default and check permissions on the server for every request; never trust client-sent IDs or roles.",
    ),
    "OWASP A02": (
        r"encrypt\w*|tls|https?|ssl|password (?:storage|hash\w*)|stor\w* passwords?|plain ?text|bcrypt|argon2|scrypt|md5|sha-?\d+",
        r"plain ?text|(?:md5|sha-?1|sha-?256|base64|des|rc4)\b|http://|(?:no|without|disable\w*) (?:tls|https|ssl|encryption)|unencrypted|not (?:hashed|encrypted)",
        r"(?:bcrypt|argon2(?:id)?|scrypt)|tls|https|encrypt(?:ed|ion)? (?:at rest|in transit)|hashed",
        "Use TLS everywhere and hash passwords with bcrypt, scrypt or Argon2; never store them in plain text.",
    ),
    "OWASP A03": (
        r"injection|sql|parameteri[sz]ed|prepared statements?|untrusted input|user input|eval|exec|queries|query|sanitiz\w+|validat\w+",
        r"(?:user|untrusted|raw|form|request) (?:input|data|params?|values?)\b.{0,30}\b(?:directly|straight|into|concat\w*|inside)\b.{0,25}(?:quer\w+|sql|commands?|shell)|string (?:concat\w*|format\w*|interpolat\w*)|f-?strings? .{0,20}(?:select|insert|update|delete)|(?:eval|exec)\b|os\.system|shell=true|(?:concat\w*|append\w*) .{0,20}(?:sql|quer\w+)|no (?:input )?validation|execute\w*\(\s*f[\"']|(?:select|insert|update|delete)\b.{0,60}(?:\{\w+\}|[\"']\s*\+|%s\W*%)",
        r"parameteri[sz]ed|prepared statements?|bound (?:parameters?|variables?)|orm\b|(?:validate|validates|validating|sanitiz\w+) (?:\w+ )?(?:input|data)|allow-?list",
        "Use parameterized queries, validate input on the server, and avoid eval and exec.",
    ),
    "OWASP A04": (
        r"insecure design|threat model\w*|abuse[- ]cases?|rate[- ]?limit\w*|brute force",
        r"(?:no|without) rate[- ]?limit\w*|unlimited (?:requests|attempts|tries)|trust\w* (?:the )?client|skip\w* threat model\w*|no threat model\w*",
        r"rate[- ]?limit\w*|threat model\w*|abuse[- ]cases?",
        "Threat-model the feature and add rate limits instead of trusting the client.",
    ),
    "OWASP A05": (
        r"misconfigur\w+|debug|verbose errors?|stack traces?|default (?:accounts?|passwords?|credentials?|logins?)|hardening",
        r"debug(?: mode)?\W+(?:is\W+)?(?:on|true|enabled)|(?:enable|leave|keep|run|turn on)\w*\W+(?:\w+\W+){0,2}debug|debug\s*=\s*true|default (?:accounts?|passwords?|credentials?|logins?)|verbose errors?|stack traces?",
        r"(?:disable\w*|turn(?:ed)? off|remove\w*|harden\w*)\W+(?:\w+\W+){0,2}(?:debug|default|verbose|stack)|debug(?: mode)?\W+(?:is\W+)?(?:off|false|disabled)|debug\s*=\s*false|generic error messages?|change\w* default (?:passwords?|credentials?)",
        "Disable debug mode and verbose errors in production and remove default accounts and passwords.",
    ),
    "OWASP A06": (
        r"outdated|unpatched|patch\w*|dependenc\w+|librar\w+|components?|updates?|npm|pip|unused|end[- ]of[- ]life",
        r"outdated|unpatched|old (?:versions?|librar\w+|packages?)|(?:never|rarely|not) (?:patch|updat)\w*|unmaintained|end[- ]of[- ]life",
        r"(?:patch\w*|updat\w+|upgrad\w+|track\w*|audit\w*|scan\w*)" + WS + r"(?:librar\w+|dependenc\w+|packages?|components?|servers?)|dependabot|up[- ]to[- ]date|patched",
        "Patch libraries and servers, track dependencies and remove unused ones.",
    ),
    "OWASP A07": (
        r"authenticat\w+|login attempts?|multi[- ]?factor|mfa|2fa|two[- ]factor|weak passwords?|breached passwords?|session ids?|brute force|lockout",
        r"(?:no|without|unlimited) (?:\w+ )?(?:lockout|mfa|2fa|rate limit\w*|login (?:limit|attempt)s?)|unlimited (?:login )?(?:attempts|tries)|weak passwords?|session ids? (?:in|via|inside) (?:the )?(?:url|query)",
        r"(?:limit\w*|throttl\w*|lock\w*) (?:\w+ )?(?:login|attempts?|accounts?)|(?:mfa|2fa|multi[- ]?factor|two[- ]factor)|breached passwords?|session ids? (?:in|via) (?:a )?(?:cookie|header)",
        "Limit login attempts, enable MFA, block weak and breached passwords, and keep session IDs out of URLs.",
    ),
    "OWASP A08": (
        r"integrity|signatures?|signed|unsigned|deserializ\w+|pickle|checksums?|supply chain|trusted sources?|unverified|untrusted (?:sources?|packages?)",
        r"unsigned|unverified|pickle|insecure deserializ\w+|deserializ\w+ (?:\w+ )?(?:untrusted|user|input|data)|(?:no|without|skip\w*) (?:\w+ )?(?:signatures?|checksums?|verification|integrity)|untrusted (?:sources?|packages?|updates?)|curl .{0,30}\| ?(?:ba)?sh|verify\s*=\s*false",
        r"(?:verif\w+|check\w*|validat\w+) (?:\w+ )?(?:signatures?|checksums?|hash\w*)|signed (?:updates?|packages?|artifacts?|builds?)|trusted (?:sources?|repositories|registries)",
        "Verify signatures on updates and packages, use trusted sources, and avoid insecure deserialization.",
    ),
    "OWASP A09": (
        r"logs?|logging|logged|monitor\w*|audit|login failures?|access control errors?|alerts?",
        r"log(?:s|ged|ging)? (?:\w+ )?(?:passwords?|secrets?|tokens?|api keys?|credit cards?|credentials?|ssn)|(?:no|without|disable\w*) (?:\w+ )?(?:logging|logs|monitoring|audit)|not (?:logged|monitored)|(?:passwords?|secrets?|tokens?)" + WS + r"(?:in|to) (?:the )?logs?",
        r"log(?:s|ged|ging)? (?:\w+ )?(?:logins?|failures?|failed|access control|errors?|events?|attempts?)|monitor\w*|audit logs?|(?:mask|redact|hash)\w* (?:\w+ )?(?:secrets?|passwords?|tokens?)|store logs? (?:safely|securely)",
        "Log logins, failures and access control errors, store logs safely, and never log passwords or secrets.",
    ),
    "OWASP A10": (
        r"ssrf|server[- ]side request forgery|user[- ](?:supplied|provided) urls?|fetch\w*|urls?|allow-?list\w*|internal (?:addresses|ips?|hosts?)|webhooks?|requests\.get",
        r"(?:fetch\w*|request\w*|download\w*|call\w*|open\w*|proxy\w*) (?:\w+ )?(?:user[- ]supplied|user[- ]provided|any|arbitrary|untrusted|given|user) urls?|user[- ](?:supplied|provided) urls?|requests\.get\(\s*(?:url|user\w*|request\.\w+)|urlopen\(\s*(?:url|user\w*)|(?:no|without) (?:an? )?(?:allow-?list|url validation)|(?:allow|access|reach)\w* (?:\w+ )?internal (?:addresses|ips?|hosts?|services?)|169\.254\.169\.254",
        r"allow-?list\w*|whitelist\w*|block\w* (?:\w+ )?(?:internal|private|localhost|metadata)|validat\w+ (?:\w+ )?urls?",
        "Allow-list destinations, block internal addresses, and never fetch user-supplied URLs blindly.",
    ),
    "NIST 800-63B Length": (
        r"password length|passphrases?|complexity|uppercase|special characters?|composition rules?|paste\w*|minimum length|symbols?",
        r"(?:require|force|enforce|mandat\w+|must (?:have|include|contain))\w* (?:\w+ )?(?:uppercase|symbols?|special characters?|numbers?|complexity|composition)|(?:block|disable|prevent|disallow)\w* (?:\w+ )?(?:paste|pasting)|(?:max|maximum)(?: password)? length (?:of )?(?:\d|1\d|2\d|3[01])\b|short passwords?|(?:min\w*|at least) (?:\w+ ){0,2}[1-7] char\w+|no (?:\w+ )?paste",
        r"(?:allow|support|accept|permit)\w* (?:\w+ )?(?:long )?(?:passphrases?|paste|pasting|long passwords?)|favou?r\w* length|length over complexity|(?:min\w*|at least) (?:\w+ ){0,2}(?:[89]|\d{2,}) char\w+",
        "Favor length over complexity: allow long passphrases and pasting, and drop forced character rules.",
    ),
    "NIST 800-63B Expiry": (
        r"password (?:change|rotation|expir\w+|aging)|change passwords?|rotat\w+ passwords?|periodic|regularly",
        CHG + r".{0,60}?\b" + SCHED + r"|" + SCHED + r".{0,40}?" + CHG + r"|password (?:expiry|expiration|rotation|aging)|passwords? expire\w*|(?:periodic|forced|mandatory|scheduled) (?:password )?(?:change|reset|rotation)",
        r"breach\w*|compromis\w+|suspect\w*",
        "Do not force scheduled password changes; require one only when a breach is known or suspected.",
    ),
    "NIST 800-63B Checking": (
        r"common passwords?|breached passwords?|password hints?|security questions?|blocklist\w*|dictionary|pwned",
        r"password hints?|security questions?|(?:allow|accept|permit)\w* (?:\w+ )?(?:common|weak|breached|leaked|compromised|expected) passwords?|(?:no|without|skip\w*) (?:\w+ )?(?:breach\w*|blocklist|blacklist|dictionary) (?:checks?|list|screening)|(?:common|breached) passwords? (?:are |is )?(?:allowed|accepted)",
        r"(?:reject|block|ban|disallow|screen|check|deny|blacklist)\w* (?:\w+ )?(?:common|weak|breached|leaked|compromised|expected) passwords?|haveibeenpwned|pwned passwords?|blocklist",
        "Reject common, expected and breached passwords, and avoid hints and security questions.",
    ),
    "NIST 800-63B Storing": (
        r"password (?:storage|hash\w*)|stor\w* passwords?|plain ?text|salted|hash\w*|pbkdf2|bcrypt|argon2|scrypt",
        r"plain ?text|(?:md5|sha-?1|sha-?256|unsalted)|not (?:hashed|salted)|(?:log|print)\w* passwords?",
        r"salted hash\w*|(?:bcrypt|argon2(?:id)?|scrypt|pbkdf2)",
        "Store only salted hashes from a slow function such as Argon2, bcrypt, scrypt or PBKDF2.",
    ),
    "NIST 800-63B Throttling": (
        r"failed logins?|login attempts?|multi[- ]?factor|mfa|two[- ]factor|2fa|throttl\w+|lockout|rate limit\w*",
        r"(?:no|without|unlimited|disable\w*) (?:\w+ )?(?:throttl\w+|lockout|rate limit\w*|mfa|2fa|multi[- ]?factor|two[- ]factor|login (?:limit|attempt)s?)|unlimited (?:login )?(?:attempts|tries)|(?:allow|permit)\w* (?:\w+ )?(?:unlimited|infinite|any number of) (?:login )?(?:attempts|tries)",
        r"(?:limit\w*|throttl\w+|lock\w*|rate[- ]limit\w*) (?:\w+ )?(?:failed )?(?:logins?|attempts?|sign-?in)|(?:mfa|2fa|multi[- ]?factor|two[- ]factor)|throttl\w+",
        "Limit failed logins and offer MFA for sensitive accounts.",
    ),
}
R = {n: (kc(a), pc(b), pc(c), d) for n, (a, b, c, d) in RAW.items()}
TOK = lambda s: {w.rstrip("s") for w in re.findall(r"[a-z0-9]+", s.lower()) if len(w) > 2 and w not in STOP}


@st.cache_resource
def load():
    t = Path(__file__).with_name("guidelines.txt").read_text(encoding="utf-8")
    cs = [c.strip() for c in t.split("\n\n") if c.strip()]
    return {n: c for c in cs for n in R if c.startswith(n)}


def norm(s):
    s = s.replace("’", "'").lower()
    s = re.sub(r"n't\b", " not", s)
    s = re.sub(r"\beverytime\b", "every time", s)
    return re.sub(r"\s+", " ", s).strip()


def signals(q, n):
    _, bad, good, _ = R[n]
    out = []
    for p, s in ((bad, -1), (good, 1)):
        for m in p.finditer(q):
            pre = re.split(r"[,;.:?!()]|\b(?:but|and|then|instead|however)\b", q[: m.start()])[-1]
            w = " ".join(pre.split()[-4:])
            neg = re.search(NEG, w) or (s < 0 and re.search(FIXW, w))
            out.append((-s if neg else s, m.group(0).strip()))
    return out


def fallback(q, cs):
    qt = TOK(q)
    df = {}
    for c in cs.values():
        for w in TOK(c):
            df[w] = df.get(w, 0) + 1
    sc = sorted(((sum(log(1 + len(cs) / df[w]) for w in qt & TOK(c)), n) for n, c in cs.items()), reverse=True)
    return [n for s, n in sc[:K] if s >= 2.5]


def review(query):
    cs = load()
    q = norm(query)
    pw = re.search(r"pass(?:word|phrase)", q)
    rows = []
    for n in R:
        if n not in cs or (n.split()[-1] in ("Length", "Expiry", "Storing") and not pw):
            continue
        h = len(set(R[n][0].findall(q)))
        s = signals(q, n)
        if h or s:
            rows.append((2 * h + 3 * len(s), n, s))
    rows.sort(key=lambda r: -r[0])
    if not rows:
        names = fallback(q, cs)
        if not names:
            return {"v": "NOT COVERED", "rule": "", "fix": "This practice is not described in the predefined guidelines.", "why": "", "src": []}
        rows = [(0, n, []) for n in names]
    pick = next((r for r in rows if any(s < 0 for s, _ in r[2])), None) or next((r for r in rows if r[2]), None) or rows[0]
    _, n, s = pick
    v = "INSECURE" if any(x < 0 for x, _ in s) else "SECURE" if s else "NEEDS REVIEW"
    fix = R[n][3]
    if v == "SECURE":
        fix = "Consistent with this guideline. Keep it in place."
    elif v == "NEEDS REVIEW":
        fix = f"Not enough detail to judge. Describe how it works, then compare with: {fix}"
    src = [cs[n]] + [cs[r[1]] for r in rows if r[1] != n][: K - 1]
    why = ", ".join(dict.fromkeys(f"“{t}”" for _, t in s))
    return {"v": v, "rule": cs[n], "fix": fix, "why": why, "src": src}


st.set_page_config(page_title="Security Guideline Assistant", page_icon="🛡️", layout="centered")
st.markdown(
    """
<style>
.stApp{background:#000;color:#fff}
[data-testid="stHeader"],[data-testid="stBottom"]{background:#000}
[data-testid="stMain"] .block-container{max-width:900px;padding-top:2rem;padding-bottom:7rem}
[data-testid="stMarkdown"],[data-testid="stMarkdown"] p,[data-testid="stMarkdown"] li,
[data-testid="stCaptionContainer"],label{color:#fff}
.hero{padding:1.2rem 0;margin-bottom:1.2rem;color:#fff}
.hero-tag{margin-bottom:.5rem;color:#ccc;font-size:.75rem;font-weight:700;letter-spacing:.06em;text-transform:uppercase}
.hero h1{margin:0;color:#fff;font-size:2rem}
.hero p{margin:.5rem 0 0;color:#ccc}
[data-testid="stChatInput"]>div{background:#111;border:1px solid #444;border-radius:10px}
[data-testid="stChatInput"] textarea{border:0;background:#111;color:#fff;caret-color:#fff}
[data-testid="stChatInput"] textarea::placeholder{color:#aaa;opacity:1}
[data-testid="stChatInput"] textarea:focus{box-shadow:none;background:#111;color:#fff}
[data-testid="stButton"] button{min-height:2.6rem;border:1px solid #555;border-radius:8px;color:#fff;background:#111;font-weight:600}
[data-testid="stButton"] button:hover{border-color:#fff;color:#000;background:#fff}
[data-testid="stChatMessage"]{padding:.8rem 1rem;border:1px solid #333;border-radius:10px;background:#111}
[data-testid="stSidebar"]{background:#080808;border-right:1px solid #333}
[data-testid="stAlert"]{border:1px solid #555;background:#111;color:#fff}
[data-testid="stAlert"] p{color:#fff}
[data-testid="stExpander"]{border-color:#444;background:#0a0a0a}
.empty{padding:1.2rem;margin:1rem 0;border:1px solid #333;border-radius:10px;background:#111;color:#fff}
</style>
<div class="hero"><div class="hero-tag">🛡️ OWASP + NIST • Offline review</div>
<h1>Security Guideline Assistant</h1>
<p>Describe a practice or paste a short code snippet and get a verdict, the matching rule, and a fix.</p></div>
""",
    unsafe_allow_html=True,
)

ss = st.session_state
ss.setdefault("msgs", [])
BOX = {"SECURE": st.success, "INSECURE": st.error, "NOT COVERED": st.info, "NEEDS REVIEW": st.warning}


def ask(q):
    ss.msgs += [{"role": "user", "content": q}, {"role": "assistant", "res": review(q)}]


def show(r):
    BOX[r["v"]](r["v"])
    if r["why"]:
        st.caption(f"Detected: {r['why']}")
    if r["rule"]:
        name, _, body = r["rule"].partition(" - ")
        st.markdown(f"**Relevant guidance**\n\n**{name}** — {body}")
    st.markdown(f"**Recommended next step**\n\n{r['fix']}")
    if len(r["src"]) > 1:
        with st.expander(f"Other related guidelines ({len(r['src']) - 1})"):
            for s in r["src"][1:]:
                st.markdown(f"- {s}")


def log_text():
    return "\n\n".join(
        m["content"] if m["role"] == "user" else f"{m['res']['v']}\n{m['res']['rule']}\n{m['res']['fix']}" for m in ss.msgs
    )


with st.sidebar:
    st.markdown("## 🛡️ Review assistant")
    st.caption("Local rule-based checker. No cloud model is used.")
    if st.button("＋  New conversation", use_container_width=True):
        ss.msgs = []
        st.rerun()
    if ss.msgs:
        st.download_button("Download chat", log_text(), "security_review.txt", use_container_width=True)
    st.divider()
    st.markdown("**Guidelines included**\n\n- OWASP Top 10\n- NIST 800-63B password guidance")
    st.caption("One practice per question gives the clearest verdict. Negations like “never log passwords” are understood.")

if not ss.msgs:
    st.markdown('<div class="empty"><h3>What would you like to check?</h3><p>Describe one practice at a time, or paste a snippet such as <code>cur.execute(f"... {uid}")</code>.</p></div>', unsafe_allow_html=True)
    st.markdown("**Try an example**")
    ex = [
        ("Password changes", "Should passwords be changed every 90 days?"),
        ("SQL input", "Can I put user input directly into SQL queries?"),
        ("Logging secrets", "Is it safe to log passwords or access tokens?"),
    ]
    for col, (lbl, q) in zip(st.columns(3), ex):
        if col.button(lbl, key=lbl, use_container_width=True):
            ask(q)
            st.rerun()

for m in ss.msgs:
    with st.chat_message(m["role"], avatar="🛡️" if m["role"] == "assistant" else "👤"):
        if m["role"] == "user":
            st.markdown(m["content"])
        else:
            show(m["res"])

q = st.chat_input("Ask about a security practice or paste a short code snippet…")
if q and q.strip():
    ask(q.strip())
    st.rerun()
