package com.lanwan.sentinel.engine.mgmt

import com.lanwan.sentinel.engine.ai.AiUserReportParser
import com.lanwan.sentinel.engine.dpi.PacketCodec
import com.lanwan.sentinel.model.WebDomAction
import com.lanwan.sentinel.model.WebDomActionType
import com.lanwan.sentinel.model.WebPageSnapshot
import kotlinx.serialization.json.*
import java.net.URL
import java.util.UUID

/**
 * Embedded Enterprise Browser <-> AI Co-Pilot Bridge (v2.6.1 hardened).
 *
 * Capabilities:
 * 1) Password & text-secret redacted DOM & iframe snapshot extractor with CSS.escape selectors.
 * 2) O(n) ReDoS-proof [WEB_ACTION:TYPE|TARGET|VALUE|DESCRIPTION] parser emitted by AI.
 * 3) Strict RFC1918/RFC3927 LAN-only + exact-origin URL allowlist (no loopback/octal/downgrade/port-pivot).
 * 4) Safe, framework-compatible JS DOM actuator enforcing allowlist for ALL action types and exact CLICK matching.
 * 5) Explicit user-triggered Keystore credential autofill gated on presence of a password input.
 */
object WebViewAiBridge {

    const val DESKTOP_USER_AGENT =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

    /**
     * Extracts clean, secret-redacted DOM snapshot across main document + same-origin frames.
     * Uses CSS.escape for safe IDs and redacts password/passphrase/psk/secret/key/token fields
     * even when rendered as type="text".
     */
    val DOM_SNAPSHOT_JS: String = """
        (function() {
          try {
            function cssEsc(v) {
              var s = String(v || '');
              if (window.CSS && typeof CSS.escape === 'function') return CSS.escape(s);
              return s.replace(/([^\w-])/g, '\\$1');
            }
            function attrEsc(v) {
              return String(v || '').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
            }
            var secretRe = /(pass(word|phrase)?|pwd|psk|secret|token|wpa.*key|wps[-_ ]?pin|wsc[-_ ]?pin|admin[-_ ]?pw|pre[-_ ]?shared|api[-_ ]?key|auth[-_ ]?key|(?:^|[^a-z])key\d*(?:$|[^a-z]))/i;
            function collectDocs(win, acc) {
              try {
                if (win && win.document) acc.push(win.document);
                for (var i = 0; i < win.frames.length; i++) {
                  collectDocs(win.frames[i], acc);
                }
              } catch (e) {}
            }
            function isVisibleEl(el) {
              try {
                if (!el || el.disabled) return false;
                var d = el.ownerDocument;
                var w = (d && d.defaultView) || window;
                var st = w.getComputedStyle ? w.getComputedStyle(el) : null;
                if (st && (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0')) return false;
                return el.offsetParent !== null || (el.getClientRects && el.getClientRects().length > 0);
              } catch (e) { return true; }
            }
            function inMainForm(el) {
              try { return !!(el.closest && el.closest('form,main,[role="main"]')); } catch (e) { return false; }
            }
            function nthSelector(el) {
              var segs = [];
              var cur = el;
              for (var depth = 0; cur && cur.nodeType === 1 && depth < 3; depth++) {
                var tag = cur.tagName.toLowerCase();
                if (cur.id) { segs.unshift('#' + cssEsc(cur.id)); break; }
                var idx = 1, sib = cur.previousElementSibling;
                while (sib) { if (sib.tagName === cur.tagName) idx++; sib = sib.previousElementSibling; }
                segs.unshift(tag + ':nth-of-type(' + idx + ')');
                cur = cur.parentElement;
              }
              return segs.join(' > ');
            }
            function buildSel(el) {
              if (el.id) return '#' + cssEsc(el.id);
              if (el.name) return '[name="' + attrEsc(el.name) + '"]';
              var dataAttrs = ['data-testid', 'data-test', 'data-id', 'data-name', 'data-action', 'data-key'];
              for (var i = 0; i < dataAttrs.length; i++) {
                var dv = el.getAttribute && el.getAttribute(dataAttrs[i]);
                if (dv) return el.tagName.toLowerCase() + '[' + dataAttrs[i] + '="' + attrEsc(dv) + '"]';
              }
              var aria = el.getAttribute && el.getAttribute('aria-label');
              if (aria) return el.tagName.toLowerCase() + '[aria-label="' + attrEsc(aria) + '"]';
              return nthSelector(el) || el.tagName.toLowerCase();
            }
            var docs = [];
            collectDocs(window, docs);
            var headings = [], inputs = [], buttons = [], texts = [];
            var rawInputs = [], rawActions = [], rawNavLinks = [];
            docs.forEach(function(doc) {
              doc.querySelectorAll('h1,h2,h3,h4,legend,.title,.tab,nav a').forEach(function(el) {
                var t = (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim();
                if (t && t.length <= 80 && headings.length < 24 && headings.indexOf(t) === -1) headings.push(t);
              });
              doc.querySelectorAll('input,select,textarea').forEach(function(el) {
                var type = (el.type || el.tagName).toLowerCase();
                if (type === 'hidden') return;
                rawInputs.push(el);
              });
              doc.querySelectorAll('button,input[type="submit"],input[type="button"],[role="button"],a[href]').forEach(function(el) {
                var t = (el.innerText || el.value || el.title || (el.getAttribute && el.getAttribute('aria-label')) || '').replace(/\s+/g, ' ').trim();
                if (!t || t.length > 50) return;
                var isNav = el.tagName.toLowerCase() === 'a' && el.getAttribute('role') !== 'button';
                if (isNav) rawNavLinks.push(el); else rawActions.push(el);
              });
              var bodyTxt = (doc.body && doc.body.innerText) ? doc.body.innerText.replace(/\s+/g, ' ').trim() : '';
              if (bodyTxt) texts.push(bodyTxt.slice(0, 2200));
            });
            function prioSort(a, b) {
              var va = isVisibleEl(a) ? 1 : 0, vb = isVisibleEl(b) ? 1 : 0;
              if (va !== vb) return vb - va;
              var fa = inMainForm(a) ? 1 : 0, fb = inMainForm(b) ? 1 : 0;
              return fb - fa;
            }
            rawInputs.sort(prioSort);
            rawActions.sort(prioSort);
            rawNavLinks.sort(prioSort);
            rawInputs.forEach(function(el) {
              if (inputs.length >= 40) return;
              var d = el.ownerDocument || document;
              var type = (el.type || el.tagName).toLowerCase();
              var sel = buildSel(el);
              var label = el.placeholder || el.getAttribute('aria-label') || el.name || el.id || '';
              if (!label && el.id) {
                try {
                  var lb = d.querySelector('label[for="' + attrEsc(el.id) + '"]');
                  if (lb) label = (lb.innerText || '').trim();
                } catch (e) {}
              }
              var fieldMeta = [el.name || '', el.id || '', label || '', el.placeholder || '', sel].join(' ');
              var isSensitive = (type === 'password') || secretRe.test(fieldMeta);
              var val = isSensitive
                ? '***REDACTED***'
                : (type === 'checkbox' || type === 'radio' ? String(el.checked) : String(el.value || '').slice(0, 60));
              inputs.push(sel + ' | type=' + type + ' | label=' + label.slice(0, 40) + ' | val=' + val);
            });
            rawActions.concat(rawNavLinks).forEach(function(el) {
              if (buttons.length >= 30) return;
              var t = (el.innerText || el.value || el.title || (el.getAttribute && el.getAttribute('aria-label')) || '').replace(/\s+/g, ' ').trim();
              if (!t || t.length > 50) return;
              var sel = buildSel(el);
              buttons.push(sel + ' => ' + t);
            });
            return JSON.stringify({
              url: String(location.href || ''),
              title: String(document.title || ''),
              headings: headings,
              inputs: inputs,
              buttons: buttons,
              visibleText: texts.join(' | ').slice(0, 4200)
            });
          } catch (err) {
            return JSON.stringify({ url: String(location.href || ''), title: '', headings: [], inputs: [], buttons: [], visibleText: 'DOM_ERR: ' + err });
          }
        })();
    """.trimIndent()

    /**
     * Parses raw output returned by WebView.evaluateJavascript (handles double-encoded JSON strings cleanly).
     */
    fun parseDomSnapshotJson(rawEvalOutput: String): WebPageSnapshot {
        val trimmed = rawEvalOutput.trim()
        if (trimmed.isBlank() || trimmed == "null") return WebPageSnapshot()
        return runCatching {
            val firstEl = Json.parseToJsonElement(trimmed)
            val obj = when (firstEl) {
                is JsonPrimitive -> Json.parseToJsonElement(firstEl.content).jsonObject
                is JsonObject -> firstEl
                else -> return WebPageSnapshot()
            }
            WebPageSnapshot(
                url = obj["url"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                title = obj["title"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                headings = obj["headings"]?.jsonArray?.mapNotNull { it.jsonPrimitive.contentOrNull }.orEmpty(),
                inputs = obj["inputs"]?.jsonArray?.mapNotNull { it.jsonPrimitive.contentOrNull }.orEmpty(),
                buttons = obj["buttons"]?.jsonArray?.mapNotNull { it.jsonPrimitive.contentOrNull }.orEmpty(),
                visibleText = obj["visibleText"]?.jsonPrimitive?.contentOrNull.orEmpty()
            )
        }.getOrDefault(WebPageSnapshot())
    }

    private val DOM_EVENT_HANDLER_REGEX = Regex("""(?i)\bon[a-z]+\s*=""")
    private val BLOCKED_DOM_TOKENS = listOf(
        "<script",
        "</script",
        "javascript:",
        "vbscript:",
        "data:text/html",
        "eval(",
        "function(",
        "document.cookie",
        "window.location",
        "srcdoc="
    )

    private fun containsUnsafeDomToken(text: String): Boolean {
        val low = text.lowercase()
        if (BLOCKED_DOM_TOKENS.any { low.contains(it) }) return true
        return DOM_EVENT_HANDLER_REGEX.containsMatchIn(text)
    }

    private data class ParsedOrigin(val scheme: String, val host: String, val effectivePort: Int)

    private fun parseOriginSafe(rawUrl: String): ParsedOrigin? {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isISOControl() }) return null
        val u = runCatching { URL(trimmed) }.getOrNull() ?: return null
        val scheme = u.protocol.lowercase()
        if (scheme != "http" && scheme != "https") return null
        if (!u.userInfo.isNullOrBlank()) return null
        val host = u.host.trim().trim('[', ']').lowercase()
        if (host.isEmpty()) return null
        val port = if (u.port != -1) {
            if (u.port !in 1..65535) return null
            u.port
        } else {
            if (scheme == "https") 443 else 80
        }
        return ParsedOrigin(scheme, host, port)
    }

    private fun isLoopbackOrSpecialHost(host: String): Boolean {
        val h = host.trim().trim('[', ']').lowercase()
        if (h == "localhost" || h.endsWith(".localhost") || h == "::1" || h == "0:0:0:0:0:0:0:1" || h == "::") {
            return true
        }
        if (h.startsWith("127.") || h.startsWith("0.") || h.startsWith("0x") || h.startsWith("+") || h.startsWith("-")) {
            return true
        }
        // Reject octal-like IPv4 literals (e.g., 0177.0.0.1 or 192.168.01.1)
        val parts = h.split('.')
        if (parts.size == 4 && parts.all { p -> p.isNotEmpty() && p.all { it in '0'..'9' } }) {
            if (PacketCodec.parseIpv4Bytes(h) == null) return true
        }
        return false
    }

    internal fun isAllowlistedNavigateTarget(rawTargetUrl: String, currentPageUrl: String = ""): Boolean {
        val trimmed = rawTargetUrl.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isISOControl() }) return false
        if (containsUnsafeDomToken(trimmed)) return false
        val targetOrigin = parseOriginSafe(trimmed) ?: return false
        if (isLoopbackOrSpecialHost(targetOrigin.host)) return false

        // D1: Strict RFC1918 / RFC3927 LAN non-loopback IPv4 only (no loopback, no octal/signed IP)
        if (PacketCodec.isLanNonLoopbackIp(targetOrigin.host)) {
            return true
        }
        // Exact origin match (scheme + host + effectivePort) — prevents HTTPS->HTTP downgrade & port pivoting
        val currentOrigin = parseOriginSafe(currentPageUrl) ?: return false
        if (isLoopbackOrSpecialHost(currentOrigin.host)) return false
        return targetOrigin == currentOrigin
    }

    fun isAllowlistedBrowserUrl(rawUrl: String, currentPageUrl: String = ""): Boolean {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isISOControl() }) return false
        return isAllowlistedNavigateTarget(trimmed, currentPageUrl.trim())
    }

    fun isAllowlistedWebAction(action: WebDomAction, currentPageUrl: String = ""): Boolean {
        val target = action.selectorOrTarget.trim()
        val value = action.value
        val desc = action.description.trim()
        if (target.isEmpty() || desc.isEmpty()) return false
        if (target.any { it == '\r' || it == '\n' || it == '\u0000' }) return false
        if (value.any { it == '\r' || it == '\n' || it == '\u0000' }) return false
        if (target.length > 180 || value.length > 256) return false
        if (containsUnsafeDomToken(target) || containsUnsafeDomToken(value)) return false
        if (action.type == WebDomActionType.NAVIGATE) {
            return isAllowlistedNavigateTarget(target, currentPageUrl)
        }
        return true
    }

    /**
     * Parses AI directives for embedded browser automation using strict O(n) balanced bracket scanning:
     *   [WEB_ACTION:FILL|#dns1|1.1.1.1|Điền DNS chính 1.1.1.1]
     *   [WEB_ACTION:SELECT|#wifi_channel|11|Chuyển Wi-Fi sang kênh 11]
     *   [WEB_ACTION:TOGGLE|#wps_enable|false|Tắt WPS để chống dò mật khẩu]
     *   [WEB_ACTION:CLICK|#btn_apply||Bấm nút Lưu / Apply cấu hình]
     *   [WEB_ACTION:NAVIGATE|http://192.168.1.1/wlan.htm||Mở trang cấu hình Wi-Fi]
     */
    fun extractWebActions(aiText: String, currentPageUrl: String = ""): List<WebDomAction> {
        val tags = AiUserReportParser.scanControlTags(aiText, allowedTags = setOf("WEB_ACTION"))
        if (tags.isEmpty()) return emptyList()
        val out = mutableListOf<WebDomAction>()
        for (tag in tags) {
            val parts = AiUserReportParser.splitTopLevelPipe(tag.payload)
            if (parts.size < 4) continue
            val type = when (parts[0].trim().uppercase()) {
                "FILL" -> WebDomActionType.FILL
                "CLICK" -> WebDomActionType.CLICK
                "SELECT" -> WebDomActionType.SELECT
                "TOGGLE" -> WebDomActionType.TOGGLE
                "NAVIGATE" -> WebDomActionType.NAVIGATE
                else -> continue
            }
            val target = parts[1].trim()
            val value = parts[2].trim()
            val desc = parts.subList(3, parts.size).joinToString("|").trim()
            if (target.isBlank() || desc.isBlank()) continue
            val candidate = WebDomAction(
                id = "web-${UUID.randomUUID().toString().take(8)}",
                type = type,
                selectorOrTarget = target,
                value = value,
                description = desc
            )
            if (!isAllowlistedWebAction(candidate, currentPageUrl)) continue
            out += candidate
        }
        return out.distinctBy { "${it.type}:${it.selectorOrTarget}:${it.value}" }.take(10)
    }

    private val CAMEL_SPLIT_REGEX = Regex("([a-z])([A-Z])")
    private val NON_ALNUM_SPLIT_REGEX = Regex("[^a-z0-9]+")
    private val KEY_TOKEN_REGEX = Regex("""(?:^|[^a-z])key\d*(?:$|[^a-z])""", RegexOption.IGNORE_CASE)
    private val PW_TOKEN_REGEX = Regex("""(?:^|[^a-z])pw\d*(?:$|[^a-z])""", RegexOption.IGNORE_CASE)
    private val TYPE_PASSWORD_REGEX = Regex("""(?i)\btype\s*=\s*["']?password\b""")

    private val SECURITY_SELECT_TOGGLE_KEYWORDS = listOf(
        "firewall", "wpa", "encrypt", "security", "open", "disable",
        "dmz", "upnp", "remote", "wan", "telnet", "ssh", "admin", "dns",
        "secret", "token", "passphrase", "wps_pin", "wscpin", "wifi_key", "admin_pw"
    )

    /**
     * Classifies potentially destructive or security-sensitive Web DOM actions
     * so UI / auto-drive ALWAYS prompts explicit user confirmation before running them.
     */
    fun isHighRiskWebAction(action: WebDomAction): Boolean {
        val hay = "${action.selectorOrTarget} ${action.description}".lowercase()
        val hasSecretWordOrKey = KEY_TOKEN_REGEX.containsMatchIn(hay) ||
            PW_TOKEN_REGEX.containsMatchIn(hay) ||
            TYPE_PASSWORD_REGEX.containsMatchIn(hay)
        return when (action.type) {
            WebDomActionType.FILL -> {
                val fillRiskKeywords = listOf(
                    "pass", "passphrase", "pwd", "psk", "wpa", "mat khau", "mật khẩu",
                    "secret", "token", "admin_key", "admin key", "admin_pw", "adminpw",
                    "pre-shared", "preshared", "wps_pin", "wpspin", "wsc_pin", "wscpin",
                    "wifi_key", "wep_key", "ssh_key", "pincode"
                )
                hasSecretWordOrKey || fillRiskKeywords.any { hay.contains(it) }
            }
            WebDomActionType.CLICK -> {
                val clickRiskKeywords = listOf(
                    "reboot", "restart", "khởi động lại", "khoi dong lai",
                    "factory", "reset", "khôi phục mặc định", "khoi phuc mac dinh",
                    "erase", "wipe", "delete profile", "format"
                )
                clickRiskKeywords.any { hay.contains(it) }
            }
            WebDomActionType.SELECT, WebDomActionType.TOGGLE -> {
                if (hasSecretWordOrKey) return true
                val expanded = CAMEL_SPLIT_REGEX.replace(
                    "${action.selectorOrTarget} ${action.value} ${action.description}",
                    "$1 $2"
                ).lowercase()
                if (listOf("wps_pin", "wscpin", "wifi_key", "admin_pw").any { expanded.contains(it) }) {
                    return true
                }
                val tokens = expanded.split(NON_ALNUM_SPLIT_REGEX).filter { it.isNotEmpty() }
                tokens.any { tok ->
                    SECURITY_SELECT_TOGGLE_KEYWORDS.any { kw ->
                        tok == kw ||
                            (kw.length >= 4 && tok.startsWith(kw)) ||
                            (tok.startsWith(kw) && tok.length > kw.length && tok.drop(kw.length).all { it.isDigit() })
                    }
                }
            }
            else -> false
        }
    }

    /**
     * Generates safe iframe-aware JavaScript to execute a single WebDomAction inside WebView.
     * Enforces `isAllowlistedWebAction` for ALL action types (not just NAVIGATE) and uses exact
     * target matching (no dangerous substring `indexOf` fallback on CLICK).
     */
    fun buildActionExecutionJs(action: WebDomAction, currentPageUrl: String = ""): String {
        if (!isAllowlistedWebAction(action, currentPageUrl)) {
            return "(function(){ return 'BLOCKED: Thao tác Web DOM không hợp lệ hoặc bị chặn bởi lớp bảo vệ an toàn'; })();"
        }
        val targetJs = jsStringLiteral(action.selectorOrTarget)
        val valueJs = jsStringLiteral(action.value)
        val typeName = action.type.name
        return """
            (function() {
              function collectDocs(win, acc) {
                try {
                  if (win && win.document) acc.push(win.document);
                  for (var i = 0; i < win.frames.length; i++) collectDocs(win.frames[i], acc);
                } catch (e) {}
              }
              function findEl(docs, sel) {
                for (var i = 0; i < docs.length; i++) {
                  var d = docs[i];
                  if (sel.charAt(0) === '#' && sel.indexOf(' ') === -1) {
                    var byId = d.getElementById(sel.slice(1));
                    if (byId) return byId;
                  }
                  try { var direct = d.querySelector(sel); if (direct) return direct; } catch (e) {}
                  var byName = d.getElementsByName(sel);
                  if (byName && byName.length > 0) return byName[0];
                  var lower = sel.toLowerCase();
                  var nodes = d.querySelectorAll('button,a,input[type="submit"],input[type="button"],label,span,li');
                  for (var j = 0; j < nodes.length; j++) {
                    var t = (nodes[j].innerText || nodes[j].value || nodes[j].title || '').replace(/\s+/g, ' ').trim().toLowerCase();
                    var aria = (nodes[j].getAttribute && (nodes[j].getAttribute('aria-label') || '')).replace(/\s+/g, ' ').trim().toLowerCase();
                    if (t === lower || (aria && aria === lower)) return nodes[j];
                  }
                }
                return null;
              }
              var docs = [];
              collectDocs(window, docs);
              var target = $targetJs;
              var val = $valueJs;
              if ('$typeName' === 'NAVIGATE') {
                window.location.href = target;
                return 'OK: Đang mở ' + target;
              }
              var el = findEl(docs, target);
              if (!el) return 'NOT_FOUND: Không thấy phần tử ' + target;
              try { el.scrollIntoView({ behavior: 'smooth', block: 'center' }); } catch (e) {}
              if ('$typeName' === 'FILL') {
                var win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
                var proto = el.tagName === 'TEXTAREA' ? win.HTMLTextAreaElement.prototype : win.HTMLInputElement.prototype;
                var setter = Object.getOwnPropertyDescriptor(proto, 'value');
                if (setter && setter.set && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA')) setter.set.call(el, val); else el.value = val;
                el.dispatchEvent(new Event('input', { bubbles: true }));
                el.dispatchEvent(new Event('change', { bubbles: true }));
                return 'OK: Đã điền ' + target;
              }
              if ('$typeName' === 'SELECT') {
                var matched = false;
                if (el.options) {
                  for (var k = 0; k < el.options.length; k++) {
                    if (el.options[k].value === val || (el.options[k].text || '').toLowerCase() === val.toLowerCase()) {
                      el.selectedIndex = k;
                      matched = true;
                      break;
                    }
                  }
                }
                if (!matched) el.value = val;
                el.dispatchEvent(new Event('change', { bubbles: true }));
                return 'OK: Đã chọn ' + val;
              }
              if ('$typeName' === 'TOGGLE') {
                var want = (val.toLowerCase() === 'true' || val === '1' || val.toLowerCase() === 'on');
                if (el.type === 'checkbox' || el.type === 'radio') {
                  if (el.checked !== want) el.click();
                  el.checked = want;
                  el.dispatchEvent(new Event('change', { bubbles: true }));
                } else {
                  el.click();
                }
                return 'OK: Đã chuyển trạng thái ' + target;
              }
              if ('$typeName' === 'CLICK') {
                el.click();
                return 'OK: Đã bấm ' + target;
              }
              return 'UNSUPPORTED';
            })();
        """.trimIndent()
    }

    /**
     * Explicit user-triggered credential autofill into standard Router/Modem/Camera login forms.
     * Only autofills username in a document/form that actually contains a password input.
     */
    fun buildCredentialAutofillJs(username: String, password: String): String {
        val uJs = jsStringLiteral(username)
        val pJs = jsStringLiteral(password)
        return """
            (function() {
              function collectDocs(win, acc) {
                try {
                  if (win && win.document) acc.push(win.document);
                  for (var i = 0; i < win.frames.length; i++) collectDocs(win.frames[i], acc);
                } catch (e) {}
              }
              var docs = [];
              collectDocs(window, docs);
              function setInputVal(el, v) {
                var win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
                var setter = Object.getOwnPropertyDescriptor(win.HTMLInputElement.prototype, 'value');
                if (setter && setter.set) setter.set.call(el, v); else el.value = v;
                el.dispatchEvent(new Event('input', { bubbles: true }));
                el.dispatchEvent(new Event('change', { bubbles: true }));
              }
              var filledUser = false, filledPass = false;
              docs.forEach(function(d) {
                var pws = d.querySelectorAll('input[type="password"]');
                if (!pws || pws.length === 0) return;
                var targetPw = null;
                for (var i = 0; i < pws.length && !filledPass; i++) {
                  if (!pws[i].disabled && pws[i].offsetParent !== null) {
                    setInputVal(pws[i], $pJs);
                    targetPw = pws[i];
                    filledPass = true;
                  }
                }
                if (!filledPass && pws.length > 0) {
                  setInputVal(pws[0], $pJs);
                  targetPw = pws[0];
                  filledPass = true;
                }
                var scope = (targetPw && targetPw.form) ? targetPw.form : d;
                var usrs = scope.querySelectorAll('input[name*="user" i],input[id*="user" i],input[name*="login" i],input[name*="account" i],input[type="text"]');
                for (var j = 0; j < usrs.length && !filledUser; j++) {
                  if (!usrs[j].disabled && usrs[j].offsetParent !== null) {
                    setInputVal(usrs[j], $uJs);
                    filledUser = true;
                  }
                }
                if (!filledUser && usrs.length > 0) {
                  setInputVal(usrs[0], $uJs);
                  filledUser = true;
                }
              });
              return (filledUser || filledPass) ? 'OK: Đã tự điền tài khoản từ Keystore' : 'NOT_FOUND: Không thấy ô đăng nhập trên trang này';
            })();
        """.trimIndent()
    }

    fun jsStringLiteral(s: String): String {
        val sb = StringBuilder("\"")
        for (ch in s) {
            when {
                ch == '\\' -> sb.append("\\\\")
                ch == '"' -> sb.append("\\\"")
                ch == '<' -> sb.append("\\u003c")
                ch == '\n' -> sb.append("\\n")
                ch == '\r' -> sb.append("\\r")
                ch == '\t' -> sb.append("\\t")
                ch == '\u2028' -> sb.append("\\u2028")
                ch == '\u2029' -> sb.append("\\u2029")
                ch.code < 0x20 -> sb.append(String.format("\\u%04x", ch.code))
                else -> sb.append(ch)
            }
        }
        sb.append("\"")
        return sb.toString()
    }
}
