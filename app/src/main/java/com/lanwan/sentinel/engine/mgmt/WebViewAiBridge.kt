package com.lanwan.sentinel.engine.mgmt

import com.lanwan.sentinel.model.WebDomAction
import com.lanwan.sentinel.model.WebDomActionType
import com.lanwan.sentinel.model.WebPageSnapshot
import kotlinx.serialization.json.*
import java.util.UUID

/**
 * Embedded Enterprise Browser <-> AI Co-Pilot Bridge (v1.8).
 *
 * Capabilities:
 * 1) Password-redacted DOM & iframe snapshot extractor so AI can inspect ANY Router/Modem/Camera/NAS Web UI.
 * 2) Structured [WEB_ACTION:TYPE|TARGET|VALUE|DESCRIPTION] parser emitted by AI.
 * 3) Safe, framework-compatible JS DOM actuator (supports legacy modem framesets, LuCI, RouterOS WebFig,
 *    TP-Link, VNPT iGate, Viettel ZTE/Huawei, Hikvision/Dahua, React/Vue SPAs).
 * 4) Explicit user-triggered Keystore credential autofill helper.
 */
object WebViewAiBridge {

    const val DESKTOP_USER_AGENT =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

    /**
     * Extracts clean, password-redacted DOM snapshot across main document + same-origin frames.
     */
    val DOM_SNAPSHOT_JS: String = """
        (function() {
          try {
            function collectDocs(win, acc) {
              try {
                if (win && win.document) acc.push(win.document);
                for (var i = 0; i < win.frames.length; i++) {
                  collectDocs(win.frames[i], acc);
                }
              } catch (e) {}
            }
            var docs = [];
            collectDocs(window, docs);
            var headings = [], inputs = [], buttons = [], texts = [];
            docs.forEach(function(doc) {
              doc.querySelectorAll('h1,h2,h3,h4,legend,.title,.tab,nav a').forEach(function(el) {
                var t = (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim();
                if (t && t.length <= 80 && headings.length < 24 && headings.indexOf(t) === -1) headings.push(t);
              });
              doc.querySelectorAll('input,select,textarea').forEach(function(el) {
                if (inputs.length >= 40) return;
                var type = (el.type || el.tagName).toLowerCase();
                if (type === 'hidden') return;
                var sel = el.id ? ('#' + el.id) : (el.name ? ('[name="' + el.name + '"]') : el.tagName.toLowerCase());
                var label = el.placeholder || el.getAttribute('aria-label') || el.name || el.id || '';
                if (!label && el.id) {
                  var lb = doc.querySelector('label[for="' + el.id + '"]');
                  if (lb) label = (lb.innerText || '').trim();
                }
                var val = type === 'password' ? '***REDACTED***' : (type === 'checkbox' || type === 'radio' ? String(el.checked) : String(el.value || '').slice(0, 60));
                inputs.push(sel + ' | type=' + type + ' | label=' + label.slice(0, 40) + ' | val=' + val);
              });
              doc.querySelectorAll('button,input[type="submit"],input[type="button"],a[href]').forEach(function(el) {
                if (buttons.length >= 30) return;
                var t = (el.innerText || el.value || el.title || '').replace(/\s+/g, ' ').trim();
                if (!t || t.length > 50) return;
                var sel = el.id ? ('#' + el.id) : (el.name ? ('[name="' + el.name + '"]') : t);
                buttons.push(sel + ' => ' + t);
              });
              var bodyTxt = (doc.body && doc.body.innerText) ? doc.body.innerText.replace(/\s+/g, ' ').trim() : '';
              if (bodyTxt) texts.push(bodyTxt.slice(0, 2200));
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

    /**
     * Parses AI directives for embedded browser automation:
     *   [WEB_ACTION:FILL|#dns1|1.1.1.1|Điền DNS chính 1.1.1.1]
     *   [WEB_ACTION:SELECT|#wifi_channel|11|Chuyển Wi-Fi sang kênh 11]
     *   [WEB_ACTION:TOGGLE|#wps_enable|false|Tắt WPS để chống dò mật khẩu]
     *   [WEB_ACTION:CLICK|#btn_apply||Bấm nút Lưu / Apply cấu hình]
     *   [WEB_ACTION:NAVIGATE|http://192.168.1.1/wlan.htm||Mở trang cấu hình Wi-Fi]
     */
    fun extractWebActions(aiText: String): List<WebDomAction> {
        // Supports nested [...] such as [name="dns1"] or input[name="ssid"] inside selector/value/description
        val regex = Regex(
            """\[WEB_ACTION:(FILL|CLICK|SELECT|TOGGLE|NAVIGATE)\|((?:\[[^\]]*\]|[^|\]])+)\|((?:\[[^\]]*\]|[^|\]])*)\|((?:\[[^\]]*\]|[^\]])+)\]""",
            RegexOption.IGNORE_CASE
        )
        val out = mutableListOf<WebDomAction>()
        for (m in regex.findAll(aiText)) {
            val type = when (m.groupValues[1].uppercase()) {
                "FILL" -> WebDomActionType.FILL
                "CLICK" -> WebDomActionType.CLICK
                "SELECT" -> WebDomActionType.SELECT
                "TOGGLE" -> WebDomActionType.TOGGLE
                "NAVIGATE" -> WebDomActionType.NAVIGATE
                else -> continue
            }
            val target = m.groupValues[2].trim()
            val value = m.groupValues[3].trim()
            val desc = m.groupValues[4].trim()
            if (target.isBlank() || desc.isBlank()) continue
            out += WebDomAction(
                id = "web-${UUID.randomUUID().toString().take(8)}",
                type = type,
                selectorOrTarget = target,
                value = value,
                description = desc
            )
        }
        return out.distinctBy { "${it.type}:${it.selectorOrTarget}:${it.value}" }.take(10)
    }

    /**
     * Generates safe iframe-aware JavaScript to execute a single WebDomAction inside WebView.
     */
    fun buildActionExecutionJs(action: WebDomAction): String {
        if (action.type == WebDomActionType.NAVIGATE) {
            val trimmed = action.selectorOrTarget.trim()
            val safeScheme = trimmed.startsWith("http://", ignoreCase = true) ||
                trimmed.startsWith("https://", ignoreCase = true)
            if (!safeScheme) {
                return "(function(){ return 'BLOCKED: Chỉ cho phép điều hướng URL http:// hoặc https://'; })();"
            }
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
                    if (t === lower || (lower.length >= 3 && t.indexOf(lower) !== -1)) return nodes[j];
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
                    if (el.options[k].value === val || (el.options[k].text || '').toLowerCase().indexOf(val.toLowerCase()) !== -1) {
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
                for (var i = 0; i < pws.length && !filledPass; i++) {
                  if (!pws[i].disabled && pws[i].offsetParent !== null) {
                    setInputVal(pws[i], $pJs);
                    filledPass = true;
                  }
                }
                if (!filledPass && pws.length > 0) {
                  setInputVal(pws[0], $pJs);
                  filledPass = true;
                }
                var usrs = d.querySelectorAll('input[name*="user" i],input[id*="user" i],input[name*="login" i],input[name*="account" i],input[type="text"]');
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
            when (ch) {
                '\\' -> sb.append("\\\\")
                '"' -> sb.append("\\\"")
                '<' -> sb.append("\\u003c")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                '\u2028' -> sb.append("\\u2028")
                '\u2029' -> sb.append("\\u2029")
                else -> sb.append(ch)
            }
        }
        sb.append("\"")
        return sb.toString()
    }
}
