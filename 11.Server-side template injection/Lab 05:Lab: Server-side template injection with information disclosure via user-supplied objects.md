# Lab 5 — SSTI with Information Disclosure via User-Supplied Objects

| | |
|---|---|
| **Platform** | PortSwigger Web Security Academy |
| **Difficulty** | PRACTITIONER |
| **Framework / engine** | Django template engine (Python) |
| **Root cause** | An object is passed into the template context in a way that exposes far more than intended — including the framework's `settings` object |
| **Goal** | Steal and submit the framework's **secret key** |
| **Credentials** | `content-manager:C0nt3ntM4n4g3r` |
| **Injection point** | Product description template editor |

> The teaching point: SSTI impact isn't always RCE. Here the payload is pure **information disclosure** — the template context itself leaks secrets.

---

## 1. Methodology

```
Detect  →  Fingerprint  →  Enumerate the context ({% debug %})  →  Read the secret
```

---

## 2. Detect the injection

1. Log in as `content-manager:C0nt3ntM4n4g3r`.
2. Edit a product description template.
3. Replace an expression with the standard fuzz string:

```
${{<%[%'"}}%\
```

4. Save and view the product page. The error output identifies the framework: **Django**.

---

## 3. Fingerprint the engine

| Syntax | Meaning in Django |
|---|---|
| `{{ expression }}` | Renders a variable/expression |
| `{% statement %}` | Executes a template tag (control flow, `debug`, `load`, …) |
| `{# comment #}` | Comment |
| `{{ value\|filter }}` | Applies a filter (e.g. `{{ name\|length }}`) |

Django is logic-restricted too — no arbitrary Python expressions — but its **built-in tags** and the **objects in the template context** are the attack surface.

---

## 4. Enumerate the context with `{% debug %}`

Django's built-in `debug` tag dumps the template context — the objects and properties reachable from inside the template.

Enter this in the template and save:

```django
{% debug %}
```

The output lists all available objects/properties. Crucially, one of them is:

```
settings
```

> `{% debug %}` is a documented Django built-in: https://docs.djangoproject.com/en/stable/ref/templates/builtins/#debug — it prints the context to help template authors. In a vulnerable app it becomes an attacker's context enumerator.

---

## 5. Exploit — read the secret key

Django's `settings` object holds the framework configuration, including `SECRET_KEY` — used to cryptographically sign sessions, cookies, and tokens.

Replace the debug statement with:

```django
{{ settings.SECRET_KEY }}
```

Save the template and view the product page. The page now renders the framework's secret key. Click **Submit solution**, paste the key, and the lab is solved.

---

## 6. Why leaking `SECRET_KEY` is dangerous

Django uses `SECRET_KEY` for all cryptographic signing. With it, an attacker can:

- **Forge session cookies** — session data is signed with `SECRET_KEY`; forging a valid signature allows session/auth bypass (e.g. setting `is_staff`/`is_superuser`).
- **Forge password-reset tokens** — reset links are signed with the key.
- **Forge other signed values** — anything using `django.core.signing`, signed cookies, etc.
- **Bypass integrity checks** — tamper with any signed payload.

Key rotation is mandatory after exposure.

---

## 7. Automation (Burp workflow)

The template editor sits behind a login, so drive it through your session:

1. Proxy through Burp, log in as `content-manager`, open a product template, click **Save** once.
2. In **Proxy → HTTP history**, find the save request and send it to **Repeater**.
3. Replace the template body with each stage:

```http
POST /admin/edit/template HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Cookie: session=YOUR-SESSION
Content-Type: application/x-www-form-urlencoded

template=%7B%25+debug+%25%7D
```

then

```http
POST /admin/edit/template HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Cookie: session=YOUR-SESSION
Content-Type: application/x-www-form-urlencoded

template=%7B%7B+settings.SECRET_KEY+%7D%7D
```

4. Browse to the product page to trigger rendering and read the key.

> Capture the real save request from your own HTTP history — the exact path/parameter name may differ by deployment.

---

## 8. Why it works

- The app lets a privileged user edit templates (SSTI by design), but the template context is built by passing in an object that exposes more than the template should see — including `settings`.
- Django's `{% debug %}` tag faithfully dumps the context, revealing that `settings` is reachable.
- Django resolves `settings.SECRET_KEY` as an attribute access on the settings object, so the interpolation prints the secret.

```python
# Vulnerable — privileged objects in the template context
context = {"product": product, "settings": settings}
render(request, "product.html", context)

# Safe — only the data the template needs
context = {"product": product}
```

---

## 9. Remediation (defensive takeaway)

- **Whitelist template context variables** — never pass framework/global objects like `settings` into user-editable templates.
- **Restrict or disable the `debug` tag** in production; it is an information-disclosure primitive.
- Keep template editing admin-only, and audit which objects the editor's context exposes.
- **Rotate `SECRET_KEY` immediately** if it has ever been exposed, and store it in a secrets manager rather than source code.
- Prefer logic-less, sandboxed template engines for any user-supplied templates.
