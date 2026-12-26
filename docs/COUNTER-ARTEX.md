# Counter-ARTEX Map — Blurex

Study basis (read-only, 2026-12-26): the public repository
**BaaRai/ARTEX** (https://github.com/BaaRai/ARTEX), the community
continuation of Autumn-27/ARTEX, AGPL-3.0. ARTEX was not run, no code
was copied, and no target was scanned. This map connects each real
ARTEX component to its defensive counter in Blurex. Footprints
resembling ARTEX do not prove ARTEX; attribution needs more evidence.

## What ARTEX is

A self-hosted, model-agnostic, LLM-driven autonomous penetration
testing platform: one Go binary with an embedded Next.js console and
PostgreSQL. A **planner** splits a goal into intents and dispatches
them to **N concurrent workers** (default 3) that execute real tools
(Kali/Bash/HTTP) in per-task sandbox containers. Results are written
into **dual graphs** — a shared asset graph and a per-task exploration
graph — and every finding is bound to captured request/response
evidence from a recording MITM proxy and a browser extension. Skills
include api-recon, api-security, nuclei-scan, bbot-recon, patch-diff,
playwright-cli, ai-app-security, cloud-k8s-audit, ad-network-audit,
android and binary review. It supports OOB/OAST callbacks, traffic
replay, a retester agent, multi-LLM worker rotation with failover, a
noise governor (low-and-slow pacing), MCP servers, memory, and
human-in-the-loop approvals.

## Component → counter

| ARTEX component | Footprint in your environment | Blurex counter |
|---|---|---|
| Planner + concurrent workers | Parallel probes from coordinated sources, intent-shaped bursts | Campaign correlation (08), duel 2-to-1 per worker, ban shared egress (32) |
| Scanner toolchain (nmap, nuclei, httpx, katana, ffuf, dalfox, sqlmap, bbot) | Tool user-agents, template paths, wordlist fuzzing, 404 storms | 01 Machine Scan + 11 Bot Behaviour; WAF block + decoy banners |
| Content discovery | Probes of /.env, /.git, /admin, /actuator… | 09 Honeypot; ban after strikes |
| api-recon / api-security skills | /swagger, /openapi, GraphQL introspection | WAF `api-recon` offence; disable public schema, auth-gate docs |
| OOB/OAST callbacks | interact.sh / oast.* / collaborator DNS+HTTP hits | 23 DNS Anomaly + 22 Exfiltration; block callback domains at egress |
| Browser automation (playwright) | HeadlessChrome / Playwright / webdriver signals | 11 Bot Behaviour + 10 Credential; step-up challenge, revoke sessions |
| Session capture + traffic replay | Replayed requests, identity-diff (authz) probing | Session binding, replay alerts, 28 Cloud Key Abuse |
| IDOR / broken access control tests | Sequential object-ID enumeration | Per-object authorization, enumeration rate-limit, 25 Privilege Escalation |
| patch-diff skill | Exploit attempts hours after disclosure | 02 Auto-Exploit; WAF virtual-patch, fast internet-facing patching |
| Retester agent | Identical exploit request repeated | Ban on repeat; verify fix, 33 SOC Report |
| Noise governor (low-and-slow) | Jittered, low-rate but machine-regular pacing | 24 Beaconing long-window correlation |
| MCP / skills / memory | Malicious skill files, prompt injection into agents | 05 Prompt Injection + 21 Agent Skill Scanner |
| cloud-k8s-audit / ad-network-audit | K8s/AD enumeration, SPN/Kerberoast patterns | 28 Cloud Key Abuse + 26 Lateral Movement; least privilege |
| Credential attacks | Stuffing/spraying, failed-login bursts | 10 Credential Stuffing; MFA step-up, lockouts |
| Multi-LLM rotation | Provider changes, behaviour unchanged | Behavioural fingerprinting (08/30), not provider fingerprinting |
| Dual graphs / evidence store | (Attacker-side; not visible to defender) | Blurex builds its own evidence graph from defender logs; no claim to read theirs |

## Honest limits

- Blurex detects footprints in the defender's own logs/traffic; it
  never intrudes into attacker systems and cannot see ARTEX's graphs,
  planner, or prompts unless the operator lawfully holds leaked logs.
- Detection is heuristic and tested on synthetic footprints, not on
  live ARTEX traffic. No accuracy or attribution claim beyond that.
- Model reasoning is BYOK: each operator sets their own key/endpoint
  (see README). Without a validated endpoint Blurex fails closed and
  issues no verdict.

---

# خريطة مواجهة ARTEX — Blurex

أساس الدراسة (قراءة فقط، ٢٠٢٦-١٢-٢٦): المستودع العام **BaaRai/ARTEX**
(https://github.com/BaaRai/ARTEX)، الاستمرار المجتمعي لمشروع
Autumn-27/ARTEX برخصة AGPL-3.0. لم يُشغَّل ARTEX ولم تُنسخ أي شيفرة
ولم يُمسح أي هدف. تربط هذه الخريطة كل مكوّن حقيقي في ARTEX بضده
الدفاعي في Blurex. البصمات الشبيهة بـARTEX لا تثبت أنه ARTEX؛
الإسناد يحتاج أدلة أكثر.

## ما هو ARTEX

منصة اختبار اختراق ذاتية الاستضافة يقودها نموذج لغوي: ثنائي Go واحد
بواجهة Next.js مدمجة وقاعدة PostgreSQL. **مخطّط** يقسّم الهدف إلى
نوايا ويوزّعها على **عمال متوازين** (٣ افتراضياً) ينفّذون أدوات
حقيقية (Kali/Bash/HTTP) في حاويات معزولة لكل مهمة. تُكتب النتائج في
**رسمين**: رسم أصول مشترك ورسم استكشاف لكل مهمة، وكل نتيجة مرتبطة
بطلب/رد ملتقط عبر بروكسي تسجيل وإضافة متصفح. المهارات تشمل استطلاع
API ومسح nuclei وbbot ومقارنة التصحيحات ومتصفح playwright وأمن
تطبيقات AI وتدقيق السحابة/K8s وشبكات AD. ويدعم نداءات OAST وإعادة
تشغيل الحركة ووكيل إعادة اختبار وتدوير نماذج متعددة ومنظّم ضجيج
(إيقاع بطيء) وMCP وذاكرة وموافقات بشرية.

## المكوّن ← الضد

| مكوّن ARTEX | البصمة في بيئتك | ضد Blurex |
|---|---|---|
| المخطّط + العمال المتوازون | فحوص متوازية من مصادر منسّقة | ربط الحملة (٠٨)، مبارزة ٢ مقابل ١، حظر المخرج المشترك (٣٢) |
| سلسلة أدوات المسح | وكلاء مستخدم الأدوات، تخمين القوائم، عواصف 404 | ٠١ كشف المسح الآلي + ١١ سلوك الروبوت؛ حظر WAF ولافتات خادعة |
| اكتشاف المحتوى | فحص /.env و/.git و/admin | ٠٩ مصيدة العسل؛ حظر بعد ضربات |
| مهارات API | /swagger و/openapi واستبطان GraphQL | مخالفة `api-recon` في WAF؛ تعطيل المخطط العام |
| نداءات OAST | ضربات interact.sh وoast.* | ٢٣ شذوذ DNS + ٢٢ تسريب البيانات؛ حظر نطاقات النداء |
| أتمتة المتصفح | HeadlessChrome وPlaywright | ١١ + ١٠؛ تحدٍّ إضافي وإلغاء الجلسات |
| التقاط الجلسة وإعادة الحركة | طلبات معادة ومقارنة هويات | ربط الجلسة بالجهاز وتنبيه الإعادة (٢٨) |
| اختبارات IDOR | تعداد متسلسل لمعرّفات الكائنات | تفويض لكل كائن وحدّ معدل (٢٥) |
| مهارة مقارنة التصحيح | استغلال بعد ساعات من الإفصاح | ٠٢ كشف الاستغلال الآلي؛ ترقيع افتراضي في WAF |
| وكيل إعادة الاختبار | طلب استغلال متطابق متكرر | حظر عند التكرار وتوثيق الإصلاح (٣٣) |
| منظّم الضجيج البطيء | إيقاع منخفض لكنه منتظم آلياً | ٢٤ كشف الإشارات الدورية بنافذة طويلة |
| MCP والمهارات والذاكرة | ملفات مهارات خبيثة وحقن أوامر | ٠٥ حقن الأوامر + ٢١ فحص مهارات الوكلاء |
| تدقيق السحابة/K8s/AD | تعداد K8s/AD وأنماط Kerberoast | ٢٨ إساءة مفاتيح السحابة + ٢٦ الحركة الجانبية |
| هجمات الاعتماد | حشو/رش كلمات المرور | ١٠؛ MFA إضافي وقفل الحسابات |
| تدوير النماذج | يتغير المزوّد والسلوك ثابت | بصمة سلوكية لا بصمة مزوّد (٠٨/٣٠) |
| الرسمان ومخزن الأدلة | (عند المهاجم؛ غير مرئي للمدافع) | يبني Blurex رسم أدلته من سجلات المدافع؛ لا ادعاء بقراءة رسومهم |

## حدود صادقة

- يكشف Blurex البصمات في سجلات المدافع وحركته فقط؛ لا يقتحم أنظمة
  المهاجم ولا يرى رسوم ARTEX أو مخطّطه أو أوامره إلا إذا امتلك
  المشغّل سجلات مسرّبة قانونياً.
- الكشف استدلالي ومُختبَر على بصمات اصطناعية لا على حركة ARTEX حية،
  ولا ادعاء دقة أو إسناد أبعد من ذلك.
- استدلال النماذج بمفتاح المشغّل نفسه (BYOK)؛ بلا نقطة صالحة يُغلق
  Blurex بأمان ولا يصدر أي حكم.
