# Mail DNS Check · Web service

Check a domain's SPF, DKIM, DMARC, and MX records with analysis and visual alerts, analyze a real message (`.eml`) to see whether it was actually DKIM-signed, and export everything as a PDF report.

🇮🇹 Documentazione in italiano: [README-ITALIAN.md](README-ITALIAN.md)

# Demo

https://muninn.ovh/maildns/

Direct check through a link: https://muninn.ovh/maildns/?domain=example.com

## Requirements

- Linux with PHP 7.4+ (tested on 8.x), `proc_open` enabled
- `dig` (`dnsutils` on Debian/Ubuntu, `bind-utils` on RHEL/Rocky)
- No PHP extension needed for DKIM keys: RSA keys are parsed by a built-in DER reader (exact size, same result on every server)
- A web server with PHP support (Apache + mod_php, Nginx + PHP-FPM, or simply `php -S` for testing)

```bash
# Debian/Ubuntu
apt install php-cli php-fpm dnsutils

# RHEL/Rocky
dnf install php php-fpm bind-utils
```

## Files

```text
maildns-check/
├── index.html            # UI (Italian + English)
├── api.php               # backend (DNS queries + analysis)
├── README.md             # this file
├── README-ITALIAN.md     # Italian documentation
├── LICENSE               # GPL-3.0
├── LICENSE_PDFMAKE       # MIT (pdfmake)
└── include/
    ├── pdfmake.min.js    # PDF library (bundled, no CDN)
    └── vfs_fonts.js      # Roboto font for pdfmake
```

The files in `include/` are already included. No runtime download is needed, so it works offline and in air-gapped environments.

## Deployment

### Quick test (built-in server)

```bash
cd /path/to/maildns-check
php -S 0.0.0.0:8080
# open http://localhost:8080/
```

### Apache

Copy the entire folder into the DocumentRoot (for example, `/var/www/html/maildns/`). No extra configuration is needed.

### Nginx + PHP-FPM

```nginx
location /maildns/ {
    root /var/www/html;
    index index.html;
    try_files $uri $uri/ =404;
}
location ~ \.php$ {
    root /var/www/html;
    fastcgi_pass unix:/run/php/php-fpm.sock;
    fastcgi_index index.php;
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
}
```

### Configuration

No configuration file is needed. The few tunables are constants at the top of `api.php`:

| Constant | Default | Meaning |
|---|---|---|
| `DEFAULT_RESOLVER` | `1.1.1.1` | Resolver used when none is given |
| `DEFAULT_LANG` | `en` | Language of API messages when none is requested or detected |
| `DIG_TIMEOUT` / `DIG_TRIES` | `2` / `2` | Seconds per try and tries of each `dig` query |
| `TIME_BUDGET` | `20` | Max seconds of DNS work per request |
| `MAX_CONCURRENT` | `4` | Max analyses running at the same time (all clients) |
| `MAX_PER_IP` | `2` | Max analyses running at the same time for one client IP |
| `RETRY_AFTER` | `5` | Seconds suggested to a client that gets HTTP 429 |
| `MAX_SELECTORS` | `100` | Max DKIM selectors per request |

To accept `.eml` files up to 5 MB, PHP needs `upload_max_filesize` and `post_max_size` of at least `5M` (the PHP default for uploads is `2M`). A larger file is rejected with a clear error.

## Features

### Language

- The interface is available in **Italian and English**.
- The language is **detected automatically** from the browser (`navigator.languages`): Italian for Italian browsers, English for everyone else.
- The `IT` / `EN` switch in the header overrides the detection; the choice is remembered in the browser (`localStorage`).
- `?lang=it` or `?lang=en` in the URL forces a language for that visit.
- The messages of the analysis are localized by the API (`lang` field, or the `Accept-Language` header), so the on-screen report, the PDF and the JSON all use the same language.

### Direct link (`?domain=`)

Open the page with a `domain` parameter and the analysis starts immediately, handy to send a live check to someone:

```text
https://your-host/maildns/?domain=example.com
https://your-host/maildns/?domain=example.com&resolver=8.8.8.8
https://your-host/maildns/?domain=example.com&selectors=selector1,google
https://your-host/maildns/?domain=example.com&lang=en
```

| Parameter | Meaning |
|---|---|
| `domain` | Domain to analyze (starts the analysis) |
| `resolver` | DNS resolver IP (optional) |
| `selectors` | Custom DKIM selectors, comma separated (optional) |
| `lang` | `it` or `en` (optional, otherwise detected) |

After every analysis the address bar is updated with the matching link, and the report shows a **Share this check** box with a copy button.

### Input
- Domain field plus DNS resolver IP
- **.eml upload** (drag and drop or click to select). The domain is detected from the `From` header, with fallback to Sender / Return-Path / Reply-To and, as a last resort, `d=` from the DKIM signature. Client-side parsing uses the first 256 KB.
- DKIM selectors are taken **only from `DKIM-Signature` headers whose `d=` is aligned with the analyzed domain** (same domain, a subdomain or a parent of it): the key lives at `<s>._domainkey.<d>`, so `s=` is always read together with its own `d=`.
- `ARC-Message-Signature` / `ARC-Seal` headers are **ignored** for DKIM lookups: they are added by intermediate servers (gateways, anti-spam filters) and their selector and domain belong to those servers, not to the sender. They are only shown as information.
- If the EML has no usable DKIM signature for the domain, the default selector list is used.
- The upload box shows the result right away: selectors found, "no signature in the message · internal mail" (blue) or "no signature in the message" (red).
- Loading an EML always sets the domain field to the sender domain of the message, replacing whatever was typed, so the report never mixes the DNS checks of one domain with a message of another. The domain is cleared when the EML is removed.
- Keys of EML signatures not aligned with the analyzed domain are looked up separately (`dkim_eml`): they are used only by the message verdict and never appear in the DKIM section of the analyzed domain.
- Advanced options: custom DKIM selectors. They are **checked together with** the selectors found in the EML.

### Message analysis (EML)
Shown as a highlighted card at the top of the report (and as the first section of the PDF) whenever an `.eml` is uploaded. It distinguishes the **signature in the message** from the **keys published in DNS**:

| Result | Color | Meaning |
|---|---|---|
| DKIM-signed message | green | Signature aligned with the domain, active key found in DNS |
| No signature · internal mail | blue | Sender and all To/Cc recipients in the same domain: Microsoft 365 and other providers do not DKIM-sign mail that stays inside the tenant |
| No signature in the message | red | Sent to external recipients without `DKIM-Signature`; the card says whether keys exist in DNS (sending problem) or not (DKIM not configured) |
| DKIM signature not aligned | red | Signed only by other domains (e.g. an ESP's own domain): does not count for DMARC alignment |
| Signed with an unusable key | red | The selector used by the signature publishes an invalid key (bad base64, Ed25519 not 32 bytes) |
| Signed with a revoked key | red | The selector used by the signature has an empty `p=` in DNS: verification fails at the recipient |
| Signature present, key not found | yellow | The selector used in the signature has no key in DNS: verification will fail at the recipient |

**Alignment** follows the DMARC `adkim` tag of the domain:

- `exact`: `d=` is identical to the sender domain. Always aligned.
- `relaxed`: `d=` and the sender domain have the **same Organizational Domain** (e.g. `d=mail.example.com` and `From: news.example.com`). Aligned with the default `adkim=r`, **not** aligned with `adkim=s`.
- `none`: different Organizational Domains. `unknown`: a temporary DNS error prevented the check; the card shows a yellow "Alignment undetermined (DNS error)" verdict, never "not aligned".
- `no_dmarc`: the sender domain has no DMARC record anywhere in its tree. Receivers do not check alignment at all, so it cannot be evaluated: the card shows a **neutral (blue)** verdict "DKIM signature present · alignment not evaluable" and suggests publishing DMARC, instead of a red "not aligned". The key of the signature is still checked (revoked / invalid / missing keys keep their red/yellow verdict).
- The Organizational Domain is found with the **DNS Tree Walk of RFC 9989** (`_dmarc` records, `psd=y` / `psd=n` tags), not with the Public Suffix List.

The card also lists sender/recipient domains, internal/external, the DMARC policy of the sender, DKIM signatures found with their alignment, other signatures with their own result (revoked, unusable, undetermined, not aligned) and ignored ARC signatures.

- The verdict concerns the **From domain** of the message (RFC 9989 Author Domain) and its DMARC policy, even when another domain was typed: a note says so when they differ. The DNS checks of the typed domain stay separate.
- Address headers are parsed per RFC 5322 §3.4, with the same rules in PHP and in the browser preview: display names and comments are ignored, so `"Support a@other.test" <b@real.test>` is `real.test`; lists are split into mailboxes and name-addr / addr-spec is chosen for each one (groups like `Team: a@x, b@y;` included). IDNA A-label TLDs (`xn--…`) are supported.
- **Sender not determinable** (RFC 9989 §4.4): a From that is missing, repeated, malformed (unclosed quote, comment or `<`) or made of mailboxes of different domains gives a yellow "Sender (From) not determinable" verdict, `eml.author_domain: null` and `eml.author_status`; the typed domain is never used in its place.
- The DMARC state of the sender drives the verdict: policy applied → green; no DMARC record at all → neutral; record invalid and not applied → neutral "DMARC not applied"; **DNS error** (or sp/np undetermined because the existence of the domain could not be checked, also when the local record is defective) → yellow "DMARC policy of the sender not verifiable".
- The tool checks domains and published keys, **not the cryptographic signature**: it never states that a message "passes DMARC". When the applicable DMARC record is invalid and not applied, an aligned signature gets a neutral "DMARC not applied" verdict.
- A DNS error is never turned into a diagnosis: a failed key query gives "Key not verifiable (DNS error)", a failed alignment check gives "Alignment undetermined (DNS error)"; other signatures (e.g. one with a revoked key) are listed in the notes.

### MX
- Sorted list by priority
- Alert if no MX records are found or if only one MX record is present
- **Null MX** (`MX 0 .`, RFC 7505): reported as "the domain does not accept mail" instead of a single MX without redundancy; a Null MX mixed with other MX records is a warning. An MX to `.` with a preference other than 0 is not a Null MX (warning)
- **No MX**: if the domain has an A/AAAA address, senders use it as an implicit MX (RFC 5321 §5.1): warning, not "cannot receive mail". Without MX and address (both answers conclusive): critical; if the A or AAAA query fails, the result is unknown and the failed query is shown

### SPF
- Parses mechanisms and the `all` qualifier: the **first** `all` is the effective one (RFC 7208 §5.1); terms after it are never evaluated, are reported and are not counted as lookups
- **Follows the `redirect=` modifier** up to 5 levels, with loop detection
- Distinguishes mechanisms from the **local record** vs the **effective record** after redirect
- **Counts DNS lookups over the whole evaluation tree** (RFC 7208 limit: 10): `include`, `a`, `mx`, `ptr`, `exists` and `redirect`, including the terms of every nested `include:` and the `a/24` / `mx/24` forms. The resolved includes are listed.
- Alerts for: `+all`, `?all`, lookups > 10, lookups >= 8, multiple records, redirect or include to a domain without SPF, loops
- Without `all` the default result for unlisted senders is **neutral** (RFC 7208 §4.7), reported as such
- Lookups > 10: PermError is described for what it is, the outcome for every sender not matched before the 10th lookup
- `redirect=` chains are followed up to 10 steps, the same limit as the DNS lookups (RFC 7208 §4.6.4)
- Recognizes that `all` is not needed in the local record when `redirect=` is present

### DMARC
- **Management mode**: `CNAME` (delegated), `direct TXT`, or **conflict** (both present)
- If CNAME is used, resolves the target and analyzes its TXT record
- **Inherited policy** (RFC 9989 DNS Tree Walk): a (sub)domain without its own `_dmarc` record gets the policy of its Organizational Domain (or PSD). The report shows the source (`_dmarc.<domain>`) and the applied tag: `sp=` for existing subdomains, `np=` for non-existent ones (falling back to `sp=`, then `p=`). An own record always takes precedence; a temporary DNS error during the walk is reported as such (status unknown), not as a missing record
- **Strict record parsing** (RFC 9989 §4.7-4.8), the same for direct, CNAME-delegated and tree-walk records: `v=` must be the first tag and exactly `DMARC1` (case-sensitive: `v=dmarc1`, `v=DMARC10` are ignored); spaces around `=` are allowed. Ignored records are reported and listed as "Ignored local records"
- **Unusable local record** (several records, CNAME target without a valid record, wrong version): the local defect stays in the diagnosis and the walk continues to the applicable parent policy
- The walk stops only on `psd=y` / `psd=n`; `psd=u` (the default) does not stop it
- **Invalid policy tags** (RFC 9989 §4.10.1): a missing/invalid `p=`, or an invalid `sp=` / `np=`, makes the record unusable. With at least one valid `rua` URI receivers act as if `p=none` (applied policy shown as "none (invalid record…)", `policy_tag: "fallback"`); without one DMARC is not applied (`applied: false`). Both are critical: no false green
- **Prominent animated pulse alert** when a CNAME + TXT conflict is detected (RFC 1034 violation)
- Tag parsing: `p`, `sp`, `np`, `t`, `pct`, `rua`, `ruf`, `adkim`, `aspf`, `fo`, `psd`
- `t=y` (test mode, RFC 9989 §4.7): reported, with the policy one level lower that receivers are asked to apply (`policy_effective`)
- `pct` is described as an RFC 7489 tag removed by RFC 9989 (ignored by up-to-date receivers)
- `rua` must hold at least one valid URI; `mailto:` needs a real `local@domain` address (`mailto:@` is not valid)
- `rua` and `ruf` are shown in dedicated boxes that support multiple values

### DKIM
- Default list of about 75 selectors (M365, Google, OVHcloud MX Plan, Fastmail, Hostinger, common ESPs such as Brevo, Mailjet, MailerLite, Constant Contact and Klaviyo, date-based selectors)
- Selectors that embed a per-account ID cannot be guessed: upload an `.eml` or enter them as custom selectors. Examples: OVHcloud MX Plan `ovhmo<ID>-selector1/2`, Email Pro `ovhemp<ID>-selector1/2`, Exchange `ovhex<ID>-selector1/2`; HubSpot `hs1-<id>`
- When the domain's mail is on OVHcloud (MX on `*.mail.ovh.net` / `*.mail.ovh.ca` or SPF `include:mx.ovh.com`) and no OVHcloud selector was found, the report explains the naming scheme and how to check the real selectors
- Custom selectors also accept the full record name copied from a DNS panel (`selector1._domainkey` or `selector1._domainkey.example.com`)
- Selectors extracted from the uploaded EML file (aligned `DKIM-Signature` only, see above), merged with the custom ones
- CNAME-delegated selectors (e.g. Microsoft 365 `selectorN-<tenant>._domainkey.<tenant>.<x>.dkim.mail.microsoft`) are followed correctly with a **single query per selector**: only real TXT records are shown, the CNAME target is never mistaken for a TXT value
- Note when a CNAME exists but no key is published at the target (normal for the inactive Microsoft 365 selector until the next key rotation)
- **Key state** for each selector, shown as a badge:

  | State | Meaning |
  |---|---|
  | Active | A public key is published |
  | Testing | Key published with the `t=y` flag |
  | Revoked | `p=` is empty: per RFC 6376 §3.6.1 the key has been revoked |
  | Invalid key | `p=` is not valid base64, an Ed25519 key is not exactly 32 bytes (RFC 8463 §4), or an RSA key is unreadable: not counted as active |
  | No key | CNAME present, no key at the target |

- A revoked key is **informational** when it is just an old selector left in DNS after a rotation, and **critical** when the uploaded message is signed with that very selector. The section turns to warning when selectors exist but none has an active key.
- **Real key size** with a built-in strict DER parser (no OpenSSL needed): supported RSA formats, each verified explicitly, are SubjectPublicKeyInfo (rsaEncryption with NULL parameters, RFC 3279 §2.3.1) and PKCS#1 `RSAPublicKey`. Minimal DER lengths and integers are required; modulus and exponent must be positive and odd, with 3 ≤ e < n (RFC 8017 §3.1). Unreadable material is **invalid**; RSA keys under 1024 bits are **invalid** (RFC 8301 §3.2). Ed25519 keys (`k=ed25519`) must be exactly 32 bytes.
- **Record validity** (RFC 6376 §3.2, §3.6.1): a repeated tag, `v=` not first or not exactly `DKIM1`, or a `k=` other than `rsa`/`ed25519` make the record **invalid**: never counted as active
- A DNS error on a selector is kept per selector (`dkim.lookup_errors`), distinct from "no key"
- More than 100 selectors: the extra ones are reported as not checked (`dkim.selectors_omitted`)
- **Wildcard protection**: a random selector is queried first. If the zone answers for it (wildcard TXT/CNAME), identical answers are discarded, and a TXT that is not a DKIM record (no `p=`, or `v=` different from `DKIM1`) is never listed as a selector.

### PDF report
The "Download PDF" button appears at the bottom of the report. The PDF is generated client-side with **pdfmake** directly from the API JSON, in the current language: no rasterization, clean vector layout, and native text wrapping. Automatic filename: `maildns-<domain>-<timestamp>.pdf`.

The page footer shows the address of **the instance that generated the report** (taken from the page URL, nothing is hardcoded), linking to the same check.

**Page-break-aware layout**:
- Every logical block (TXT record, alert, key/value table, tag row, whole DKIM selector, EML analysis box) is kept on a single page: if it does not fit in the remaining space it moves to the next page as a whole.
- Section titles and inner labels always stay together with the block that follows, so they are never left alone at the bottom of a page.
- pdfmake silently **drops** an unbreakable block taller than a page. To prevent this, block height is estimated conservatively and blocks above ~70% of the usable page height stay breakable (e.g. very long MX tables or SPF records); content is never lost.

### Interface
- **Language switch** (IT / EN) and **theme selector** (Auto / Light / Dark) in the header. Auto follows the operating system / browser preference (`prefers-color-scheme`). Both choices are remembered in the browser (`localStorage`); the theme is applied before the page renders, so there is no flash of the wrong theme.
- When the server is busy the page queues the request and retries by itself, showing a countdown.
- Readable error when the server answer is not JSON (e.g. a proxy error page).
- Footer with copyright and license.

## Security

- Inputs validated with regex (domain, selector, resolver IP). Selectors must start with a letter or a digit, so a name handed to `dig` can never be read as a command-line option.
- `dig` invoked through `proc_open` with arguments passed as an **array**. No shell injection
- **DNS errors are never mistaken for "record not found"**: timeouts, `SERVFAIL`/`REFUSED` and a missing `dig` are reported as such (section status `N/A`), and an unreachable resolver stops the request immediately with HTTP 502.
- **Abuse limits, without touching the web server**:
  - at most `MAX_CONCURRENT` analyses at the same time overall and `MAX_PER_IP` per client IP (file locks), so a single client cannot take every slot; extra requests get HTTP 429 with `Retry-After`
  - **client-side queue**: on HTTP 429 the web page shows "you are in the queue", waits the `Retry-After` time and retries by itself for up to 60 seconds. No PHP worker is held while waiting. The queue is not ordered: whoever retries first after a slot frees up gets it
  - the per-IP limit uses `REMOTE_ADDR` only (`X-Forwarded-For` can be forged) and groups IPv6 clients by /64. Behind a reverse proxy on another host every visitor shares the proxy address: raise `MAX_PER_IP` to the value of `MAX_CONCURRENT` in that case
  - at most `TIME_BUDGET` seconds of DNS work per request; selectors left unchecked are reported
  - the resolver is probed with one query before the analysis starts
  - limit of 100 selectors per request, one DNS query per selector
  - the SPF include tree is walked with a cap on depth and queries
- Limit of 5 MB for `.eml` files (multipart and JSON); upload errors and oversized requests return a clear error instead of being ignored
- JSON input is type-checked
- EML parsing is limited to the header block; values extracted from the message are validated before use and escaped before display
- `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`

Still up to you: the resolver field accepts any IP address, including private ones (useful on internal networks). On a public instance consider a rate limit at the web server or firewall level.

## API

`POST /api.php`

### Multipart form

```text
domain=example.com
resolver=1.1.1.1                # optional
selectors=selector1, google     # optional
lang=en                         # optional: it | en
eml=@/path/to/mail.eml          # optional
```

### JSON

```json
{
  "domain": "example.com",
  "resolver": "1.1.1.1",
  "selectors": ["selector1", "google"],
  "lang": "en",
  "eml_b64": "..."
}
```

Selectors: custom selectors and selectors from EML signatures aligned with the domain are merged; the default list is used only when neither is given. EML signatures of other domains go to `dkim_eml`.

Language: `lang` field > `Accept-Language` header > `DEFAULT_LANG`.

### Response (main fields)

```json
{
  "domain": "example.com",
  "resolver": "1.1.1.1",
  "lang": "en",
  "timestamp": "2026-10-19T07:00:00+00:00",
  "eml_selectors_extracted": ["selector1"],
  "selectors_used": ["selector1"],
  "eml": {
    "dkim_signed": true,
    "internal": false,
    "from_domains": ["example.com"],
    "rcpt_domains": ["gmail.com"],
    "dkim_signatures": [{ "s": "selector1", "d": "example.com", "alignment": "exact" }],
    "arc_signatures": [{ "s": "arc-20181011", "d": "gateway.example" }]
  },
  "mx": { "...": "..." },
  "spf": { "lookups": 4, "includes": ["spf.protection.outlook.com"], "...": "..." },
  "dmarc": { "...": "..." },
  "dkim": {
    "tried": 1, "count": 1, "active_count": 1, "revoked_count": 0,
    "errors": 0, "truncated": false, "issues": [],
    "found": [{
      "selector": "selector1", "domain": "example.com",
      "state": "active", "key_type": "rsa", "key_bits": 2048,
      "cname": [], "txt": ["v=DKIM1; k=rsa; p=..."], "tags": { "...": "..." }, "issues": []
    }]
  },
  "dns_errors": 0,
  "overall_status": "ok",
  "elapsed_ms": 120
}
```

- `eml` is `null` when no EML is uploaded. `alignment` is `exact`, `relaxed`, `none`, `no_dmarc`, `no_author` (From not usable) or `unknown` (DNS error).
- `dkim.found[].state` is `active`, `testing`, `revoked`, `invalid` or `no_key`; `dkim.invalid_count` counts the invalid keys.
- `dmarc.policy_domain`, `dmarc.inherited`, `dmarc.policy`, `dmarc.policy_tag` (`p` / `sp` / `np` / `fallback`), `dmarc.applied`: where the applicable policy comes from and whether DMARC applies; `managed_by` is `inherited` when found by the tree walk; `dmarc.local_records` lists local records that were ignored.
- `mx.null_mx` is `true` for a Null MX (RFC 7505).
- `eml.author_domain` / `eml.author_differs`: From domain judged by the verdict (null if undetermined); `eml.author_status`: `ok`, `absent`, `repeated`, `malformed`, `multiple`; `eml.author_dmarc`: its DMARC policy (`policy_domain`, `policy_tag`, `policy`, `policy_effective`, `applied`, `test_mode`, `adkim`).
- `dmarc.test_mode`, `dmarc.policy_effective`; `dkim.lookup_errors` (`selector`, `domain`, `error`); `dkim.selectors_omitted`; `dkim_eml` (same shape as `dkim`, `null` when every EML signature belongs to the analyzed domain).
- `elapsed_ms` covers the whole DNS work, EML alignment lookups included.
- Domains with an IDNA A-label TLD (`example.xn--p1ai`) are accepted. TXT octets that are not UTF-8 are returned as U+FFFD: the report is always valid JSON.
- Section `status` and `overall_status` are `ok`, `warning`, `critical` or `unknown` (DNS errors).

### Errors

Errors are returned as `{"error": "..."}` in the request language.

| HTTP | Cause |
|---|---|
| 400 | Invalid domain, resolver, JSON, upload or `eml_b64` (not valid base64) |
| 405 | Method other than POST |
| 413 | EML or request too large |
| 429 | Too many analyses in progress, overall (`"scope": "global"`) or from the same IP (`"scope": "ip"`). The body carries `retry_after` (seconds), also sent as the `Retry-After` header: wait and retry |
| 500 | `dig` missing or `proc_open` disabled |
| 502 | Resolver not answering, or answering `SERVFAIL`/`REFUSED` |

### CLI (curl)

```bash
curl -X POST http://localhost:8080/api.php -F domain=example.com -F selectors="selector1 selector2"

# With EML file, messages in Italian
curl -X POST http://localhost:8080/api.php -F domain=example.com -F lang=it -F eml=@mail.eml
```

> Tip: to check whether outgoing mail is really DKIM-signed, upload a message sent to an **external** recipient. Mail between mailboxes of the same domain is usually not signed by Microsoft 365.

## Credits and licenses

This project includes third-party software:

- **[pdfmake](https://github.com/bpampuch/pdfmake)** v0.2.10 by Bartek Pampuch and contributors, distributed under the **MIT** license. Client-side PDF report generation.
  - Files: `include/pdfmake.min.js`, `include/vfs_fonts.js`
  - Website: [http://pdfmake.org](http://pdfmake.org)
- **Roboto** font (included in pdfmake's vfs), Google Fonts, licensed under Apache 2.0.

The rest of the code is original.

## License

This project is released under the **GNU General Public License v3.0** (GPL-3.0). See [LICENSE](LICENSE) or <https://www.gnu.org/licenses/gpl-3.0.html>.

Third-party components keep their own licenses (see above).

## Author

https://github.com/Leproide
