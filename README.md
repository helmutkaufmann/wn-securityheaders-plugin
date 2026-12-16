# Mercator.SecurityHeaders

HTTP security headers and a Content Security Policy (CSP) for Winter CMS, configured in the backend.

## Why it is needed

A browser trusts everything a page tells it to do, unless the server says otherwise. Winter CMS does not send most of the headers that restrict this, which is why scanners such as [securityheaders.com](https://securityheaders.com) rate a default installation poorly. Security headers reduce the damage of common attacks:

| Header | Protects against |
|---|---|
| `Content-Security-Policy` | Cross-site scripting (XSS): injected scripts, scripts from unknown hosts |
| `X-Frame-Options` / `frame-ancestors` | Clickjacking: your site embedded invisibly in someone else's page |
| `X-Content-Type-Options` | Browsers interpreting an uploaded file as a script |
| `Referrer-Policy` | Leaking full URLs to other sites |
| `Permissions-Policy` | Unwanted use of camera, location, microphone and other device features |

## What it does

- Adds the headers to frontend responses. The backend (path read from `cms.backendUri`) gets only `X-Frame-Options`, `X-Content-Type-Options` and `Referrer-Policy`, and no CSP.
- Generates a random nonce per request and can add it to the `<script>` tags in your Twig templates automatically.
- Runs the CSP in **Report only** mode first and logs what *would* be blocked, with an "Allow this source" action.
- Allows per-page exceptions, controlled by a permission.
- Does **not** set `Strict-Transport-Security`. HSTS belongs on the web server; the plugin only displays it.
- Needs no Apache or nginx changes. Headers are added to responses served by PHP, not to static files.

## Installation

1. Install with Composer, from the root of your Winter project:

   ```bash
   composer require mercator/wn-securityheaders-plugin
   ```

   As long as the package is not on Packagist, register the repository first:

   ```bash
   composer config repositories.securityheaders vcs https://github.com/helmutkaufmann/wn-securityheaders-plugin
   ```

   Alternatively, copy the plugin manually to `plugins/mercator/securityheaders`.
2. Run `php artisan winter:up`.
3. Give the relevant administrators the permission **Manage security headers**.
4. Open **Settings > Security Headers**.
5. Check the **Permissions** tab before going live. Permissions-Policy is enforced immediately, also in Report only mode.

## The switches

### CSP mode

| Value | Effect |
|---|---|
| Off | No script/style/source policy is sent. (A `frame-ancestors` policy is still sent if framing is allowed for subdomains or listed sites.) |
| Report only *(default)* | Nothing is blocked. Violations appear under **Settings > CSP violations**. |
| Enforce | The browser blocks everything the policy does not allow. |

### Inline scripts

| Value | Effect | XSS protection |
|---|---|---|
| Compatible | Sends `'unsafe-inline'`. All inline scripts run. | Weak |
| Strict, automatic *(default)* | `<script>` tags written in Twig templates get the nonce when the template is compiled. Scripts arriving through variables or content do not. | Strong |
| Strict, manual | Only scripts where you wrote the nonce yourself run. | Strong |

### Allow inline event handlers *(default: off)*

Allows `onclick`, `onchange`, `onsubmit` and similar attributes (`script-src-attr 'unsafe-inline'`). A nonce cannot be applied to them. `<script>` tags still need the nonce, but an injected `<img onerror="...">` would run.

### Allow Winter AJAX callbacks *(default: off)*

Allows `data-request-success` and similar attributes. Winter executes them with `eval`, so this adds `'unsafe-eval'` to `script-src`.

### Services

Tick the services the site uses (Google Analytics, Tag Manager, Plausible, reCAPTCHA, Turnstile, Google Fonts, Google Maps, YouTube, Vimeo), or enter the host of a self-hosted service such as Matomo. The required sources are added to the right directives.

### Additional allowed sources

Free-form, one directive per line, for example `frame-src https://player.example.com`. Wildcards for all hosts, `'unsafe-inline'` and `'unsafe-eval'` cannot be entered here.

### Embedding in frames

Never, this site only *(default)*, this site and its subdomains (domain taken from `APP_URL`), a list of sites, or any site.

### Cross-Origin-Opener-Policy

On with popups allowed *(default)*, strict (`same-origin`), or off. Strict can break logins or payments that open in a popup.

### Protect the backend *(default: on)*

Adds `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff` and `Referrer-Policy` to backend responses.

### Hide from search engines *(per page, default: off)*

A checkbox on a page's **Security** tab. Sends `X-Robots-Tag: noindex, nofollow`. It does not restrict access to the page.

### Permissions

Per feature: Blocked, This site only, Everyone, or Default (leave to the browser). Camera and location default to *This site only*; microphone, payment, USB, serial, Bluetooth and MIDI default to *Blocked*. Further features can be added by name.

### Page-level editing

Decides what backend users **without** the manage permission can change on a page's **Security** tab:

- **Presets** *(default)*: pick one of the presets an administrator defined.
- **Admins only**: nothing.
- **Free**: pick a preset and enter additional allowed sources.

Per-page framing rules can only be set by users with the manage permission.

## Required changes to your site

In **Report only** mode: none.

For **Enforce** with *Strict, automatic*:

| Your site contains | What to do |
|---|---|
| `<script>` in Twig layouts, pages, partials, blocks | Nothing |
| External scripts or embeds | Add the service or host in the settings |
| `onclick=` and similar attributes | Switch on *Allow inline event handlers*, or rewrite with `addEventListener` |
| `data-request-success=` and similar | Switch on *Allow Winter AJAX callbacks*, or move the callback into a script |
| `href="javascript:doSomething()"` | Use a `<button>` with a handler |
| `<script>` built in PHP, or in Blade / plain PHP views | Add the nonce (see below) |
| `<script>` pasted into page content | Move it into a template or block |
| Inline `<script>` in HTML loaded later via AJAX | Move it into the page or an external file; the AJAX response has a different nonce than the page |

## Using the nonce in your own code

The nonce is generated by the plugin and changes on every request. You cannot define your own value: the browser only accepts the one announced in the response header.

In Twig templates you usually need nothing, as *Strict, automatic* adds it. Where you need it explicitly, use one of the following. **Both keep working when this plugin is not installed**, so they are safe in themes and plugins you share.

### Twig

```twig
<script nonce="{{ cspNonce }}">
    // ...
</script>
```

Without the plugin this renders `nonce=""` and the script runs as usual.

### PHP

The plugin publishes its nonce through Laravel's standard Vite helper, so your code does not need to reference this plugin:

```php
use Illuminate\Support\Facades\Vite;

$nonce = Vite::cspNonce() ?? '';

echo '<script nonce="' . e($nonce) . '">/* ... */</script>';
```

The `use` statement is required: Winter has no short `Vite` alias.

**Read the nonce, don't set it.** There is one nonce per request. If something has already called `Vite::useCspNonce()`, this plugin adopts that value for its header and templates, but a nonce changed while the page is rendering breaks the scripts rendered before the change. Also avoid running a second plugin that sends its own CSP header: a browser enforces both.

`Vite::cspNonce()` returns `null` when the plugin is not installed, when CSP mode is Off, in Compatible mode, and in the backend. Asset tags rendered by Laravel's Vite helper receive the nonce automatically.

### Blade

```blade
<script nonce="{{ \Illuminate\Support\Facades\Vite::cspNonce() }}">
    // ...
</script>
```

### Not recommended

The plugin also registers a Twig function, `csp_nonce()`. A template that calls it **fails to render when the plugin is not installed**. Use `cspNonce` instead.

## Recommended rollout

1. Install in **Report only**, add your services.
2. Use the site for a week or two, including forms and logged-in areas. Check **CSP violations**.
3. Allow what is legitimate and switch on the compatibility switches you need. Violation reports can be forged, so only allow hosts you recognise.
4. Switch to **Enforce** and test forms, logins and galleries.

## Notes

- Automatic mode trusts whatever is rendered as a Twig template. Never render visitor input as Twig source.
- A full-page cache would serve a stale nonce. Exclude pages with inline scripts from such caches.
- Violation reports are stored without query strings and IP addresses, and are deleted after 30 days.

## Tests

```bash
php plugins/mercator/securityheaders/tests/run.php
```

Needs no PHPUnit. The script works on a temporary copy of the project's SQLite database (`storage/database.sql`, or set `TEST_SOURCE_DB`) and does not change your data or settings. The plugin must be installed and enabled.

## License

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 Helmut Kaufmann (software@mercator).
