# Browser Storage Inspector

离线浏览器存储隐私审计 PWA。把从 DevTools、自动化脚本、测试环境或生产排查流程里导出的 `localStorage`、`sessionStorage`、Cookie 数据贴进来，工具会在本地识别常见隐私和安全风险，并导出可进入 PR、审计记录或发版清单的 JSON / CSV / Markdown 报告。

这个项目不是营销页，也不是演示壳子。它面向每天真正会碰到浏览器存储问题的人：前端工程师、QA、安全工程师、隐私合规同学、SRE 以及需要把 WebView / H5 存储状态带进缺陷单的团队。

## 真实场景

- 发版前检查前端是否把邮箱、手机号、JWT、访问凭证或过期数据留在浏览器存储里。
- 安全评审时快速判断 Cookie 是否缺少 `Secure` / `HttpOnly`，以及敏感 key 是否可被 JavaScript 读取。
- QA 在复现问题时导出浏览器存储，生成一份可分享但更容易审计的风险摘要。
- 前端团队清理长期累积的缓存 key、草稿 key、调试 payload 和历史兼容数据。
- 隐私团队追踪“数据最小化”和“保留期限”整改项，而不用把真实数据上传到第三方服务。

## 功能

- 纯静态、零构建、离线可用，可作为 PWA 安装。
- 支持 JSON、CSV 和 Cookie header 输入。
- 识别邮箱、手机号、JWT 形态字符串、卡号形态字符串、疑似密钥字段名。
- 检查大于 4 KiB 的存储项、缺失域名、过期项、Cookie 未设置 `Secure`、敏感 Cookie 未设置 `HttpOnly`。
- 按域名汇总条目数、大小和风险数量。
- 导出 JSON、CSV、Markdown，方便提交到 issue、PR、审计记录或 CI 附件。
- 核心审计逻辑在 `storage-audit.js`，可被浏览器页面和 Node 测试共用。

## 快速开始

无需安装依赖，直接打开页面即可：

```bash
python -m http.server 8146
```

然后访问：

```text
http://127.0.0.1:8146
```

也可以直接打开 `index.html`，但通过本地 HTTP 服务访问可以验证 Service Worker 和 PWA 缓存。

## 输入格式

### JSON 数组

```json
[
  {
    "domain": "app.internal.test",
    "type": "localStorage",
    "key": "userEmail",
    "value": "ada@team.test"
  },
  {
    "domain": "app.internal.test",
    "type": "cookie",
    "key": "session_token",
    "value": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZGEifQ.signature",
    "secure": false,
    "httpOnly": false,
    "sameSite": "Lax"
  }
]
```

### JSON 对象

```json
{
  "theme": "dark",
  "draft": "{\"title\":\"roadmap\"}"
}
```

对象会被当作 `localStorage` key-value map 处理。

### CSV

```csv
domain,type,key,value,expires,secure,httpOnly
app.internal.test,localStorage,userEmail,ada@team.test,,,
app.internal.test,cookie,session_token,eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZGEifQ.signature,,false,false
```

### Cookie Header

```text
session_token=abc123; theme=dark; locale=zh-CN
```

如果你需要审计 `Set-Cookie` 属性，建议转成 JSON 或 CSV，因为单个 Cookie header 无法可靠表达每个 Cookie 的 `Secure` / `HttpOnly` 状态。

## 风险规则

| 规则 | 严重度 | 说明 |
| --- | --- | --- |
| `jwt` | high | 值里出现 JWT 形态字符串 |
| `secret_key` | high | key 或 value 命中 token、secret、password、auth 等敏感词 |
| `sensitive_key_name` | high | 存储 key 名看起来包含凭证或个人信息 |
| `cookie_missing_httponly` | high | 敏感 Cookie 可被 JavaScript 读取 |
| `email` / `phone` | medium | 存在常见个人信息形态 |
| `credit_card` | medium | 存在卡号形态字符串，需人工确认 |
| `large_value` | medium | key + value 超过 4 KiB |
| `cookie_not_secure` | medium | Cookie 未标记 `Secure` |
| `expired` | low | 存储项已过期 |
| `unknown_domain` | low | 缺失域名或 origin |

风险分数用于排序和快速筛查，不替代安全评审、DPO 审查或法律意见。

## 导出

- JSON：结构化报告，适合自动处理。
- CSV：适合导入表格、BI 或审计台账。
- Markdown：适合粘贴到 PR、issue、release checklist。

## 在 CI 中使用

当前项目核心逻辑是无依赖 JavaScript。你可以在自动化测试里导出浏览器存储，再调用 `storage-audit.js` 生成报告。仓库自带 CI 会执行：

```bash
npm test
node --check app.js
node --check storage-audit.js
node --check sw.js
```

团队可以在此基础上加阈值规则，例如发现 high 风险就让流水线失败。

## 隐私与安全

- 所有审计都在浏览器本地完成，项目不包含任何网络上传逻辑。
- PWA 缓存只缓存应用外壳，不保存你粘贴的审计输入。
- 示例数据使用 `internal.test` 域名，不绑定真实服务。
- 如果输入包含真实用户数据，请按团队的数据处理规范存放导出的报告。

## 本地开发

```bash
npm test
python -m http.server 8146
```

项目结构：

```text
.
├── app.js
├── index.html
├── storage-audit.js
├── sw.js
├── styles.css
├── manifest.webmanifest
├── icons/
└── tests/
```

## 路线图

- 增加 DevTools storage export 的更多兼容格式。
- 增加可配置规则文件，便于团队定义自己的敏感 key。
- 提供 CLI 模式，让 CI 可以直接从 JSON / CSV 产出报告并按阈值退出。

## English

Browser Storage Inspector is an offline privacy audit PWA for browser storage. Paste exported `localStorage`, `sessionStorage`, or cookie data, and the app highlights common privacy and security risks without sending the data anywhere.

### Who It Helps

- Frontend teams checking release candidates for leaked personal data or credentials.
- QA engineers attaching browser storage evidence to bug reports.
- Security reviewers looking for insecure cookies and JavaScript-readable session data.
- Privacy teams tracking data minimization and retention cleanup work.
- Teams that need a lightweight tool they can run locally, inside a lab, or from an internal static host.

### Features

- Zero-build static PWA.
- JSON, CSV, and cookie header import.
- Detection for emails, phone-like numbers, JWT-like strings, card-like numbers, and sensitive key names.
- Checks for large values, unknown domains, expired items, cookies without `Secure`, and sensitive cookies without `HttpOnly`.
- Per-domain summary.
- JSON, CSV, and Markdown exports.
- Shared audit core in `storage-audit.js`, covered by Node tests.

### Run Locally

```bash
python -m http.server 8146
```

Open:

```text
http://127.0.0.1:8146
```

You can also open `index.html` directly, but serving over local HTTP lets you verify the service worker and PWA cache.

### Input

JSON array:

```json
[
  {
    "domain": "app.internal.test",
    "type": "localStorage",
    "key": "userEmail",
    "value": "ada@team.test"
  }
]
```

CSV:

```csv
domain,type,key,value,expires,secure,httpOnly
app.internal.test,localStorage,userEmail,ada@team.test,,,
```

Cookie header:

```text
session_token=abc123; theme=dark
```

For full `Set-Cookie` attribute audits, prefer JSON or CSV because a single cookie header cannot reliably preserve every cookie attribute.

### Reports

- JSON for automation.
- CSV for spreadsheets and audit registers.
- Markdown for PRs, issues, release notes, and review checklists.

### CI

```bash
npm test
node --check app.js
node --check storage-audit.js
node --check sw.js
```

You can wrap the audit core in your own CI script and fail builds when high-risk findings are detected.

### Privacy Notes

The app runs locally and does not upload audit input. The service worker caches the app shell only. Reports may contain sensitive values or identifiers, so store exported files according to your team's data handling rules.

## License

MIT
