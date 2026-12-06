# SignXML 验签准入分析：摘要算法与签名算法的策略判定

本文分析 SignXML（当前 `task/867` 分支）在 `XMLVerifier.verify()` 流程中对两类算法的准入控制：

1. **XML 内容摘要算法**（每个 `Reference` 的 `DigestMethod`）
2. **SignedInfo 签名算法**（`SignedInfo/SignatureMethod`）

并说明多引用文档的整单接受/拒绝语义，以及"策略拒绝"与"数学验签失败"的区别。

## 1. 策略来源：`SignatureConfiguration`

审批策略由 `signxml/verifier.py` 中的 `SignatureConfiguration` 数据类承载，通过 `verify(..., expect_config=...)` 传入：

- `signature_methods: frozenset[SignatureMethod]`（`verifier.py:71`）——可接受的签名算法集合，默认排除所有名字含 `SHA1` 的算法。
- `digest_algorithms: frozenset[DigestAlgorithm]`（`verifier.py:78`）——可接受的摘要算法集合，默认同样排除 SHA1。

算法枚举定义在 `signxml/algorithms.py`（`DigestAlgorithm` 于 `algorithms.py:59`，`SignatureMethod` 于 `algorithms.py:87`），URI→枚举的转换由 `InvalidInputErrorMixin._missing_`（`algorithms.py:49-52`）兜底：**无法识别的算法 URI 直接抛 `InvalidInput`**，这是准入的第一道闸（发生在策略集合检查之前）。

一个隐式策略改写：当 `verify()` 收到 `hmac_key` 且 `signature_methods` 仍为默认值时，配置被收窄为仅 HMAC 方法（`verifier.py:534-541`）；若用户自定义集合里混有非 HMAC 方法则直接抛 `InvalidInput`。

## 2. 两类算法的判定点

### 2.1 签名算法（SignatureMethod）——单次判定

- 判定函数：`XMLVerifier.check_signature_alg_expected`（`verifier.py:413-415`）。
- 调用点：`verify()` 中 `verifier.py:580`，在解析出 `SignedInfo/SignatureMethod/@Algorithm` 并转换为 `SignatureMethod` 枚举（`verifier.py:579`）之后、**任何密码学运算之前**。
- 判定逻辑：`signature_alg not in self.config.signature_methods` → 抛 `InvalidInput("Signature method ... forbidden by configuration")`。
- 每个签名只判定一次：一个 `ds:Signature` 只有一个 `SignedInfo/SignatureMethod`。

### 2.2 摘要算法（DigestMethod）——逐引用判定

- 判定函数：`XMLVerifier.check_digest_alg_expected`（`verifier.py:409-411`）。
- 调用点：`_verify_reference()` 中 `verifier.py:748`，在引用解析（`_resolve_reference`）和变换链应用（`_apply_transforms`）**之后**、摘要值比对（`verifier.py:750`）**之前**。
- 判定逻辑：`digest_alg not in self.config.digest_algorithms` → 抛 `InvalidInput("Digest algorithm ... forbidden by configuration")`。
- **每个 `Reference` 独立判定**：`verify()` 的引用循环（`verifier.py:702-710`）对 `SignedInfo` 中每个 `Reference` 调用一次 `_verify_reference`，各自读取自己的 `DigestMethod`（`verifier.py:734`）。因此多引用文档中不同引用使用不同摘要算法是完全支持的——策略是逐引用施加的，不要求全文档统一。

注意执行顺序：摘要策略检查发生在变换之后、比对之前。这意味着即使摘要值本来能匹配，只要算法被策略禁止，也会以策略错误（`InvalidInput`）而非摘要错误中止。

### 2.3 一个边界：XAdES 证书摘要不受该策略约束

`XAdESVerifier._verify_cert_digest`（`xades/xades.py:349-373`）对 `xades:CertDigest` 的 `DigestMethod` 只做枚举识别（`DigestAlgorithm(...)`），**不调用** `check_digest_alg_expected`。即 XAdES 签名属性里的证书摘要不经过 `digest_algorithms` 审批，任何已识别的摘要算法（包括 SHA1）都被接受，只有摘要不匹配才抛 `InvalidDigest`。

## 3. 多引用文档：整单接受或整单拒绝

`verify()` 对引用的处理是全有或全无（all-or-nothing）的：

1. **先验签，后验引用**。SignedInfo 的签名数学验证（X.509 路径 `verifier.py:658-667`、HMAC 路径 `verifier.py:675-686`、裸公钥路径 `verifier.py:687-698`）在引用循环之前完成。签名本身无效时，根本不会进入任何引用的摘要检查。
2. **逐引用循环，任一失败即整体中止**。`verifier.py:703-710` 的循环中，任何一个引用抛出异常（策略拒绝的 `InvalidInput`、摘要失配的 `InvalidDigest`、URI 解析失败等）都会向上传播，`verify()` 不返回任何部分结果——不存在"部分引用通过"的中间态。
3. **全部通过后才做数量断言**。所有引用都产出 `VerifyResult` 后，才检查 `expect_references` 数量（`verifier.py:712-714`，不符抛 `InvalidSignature`），最后按 `expect_references` 返回单个结果或结果列表（`verifier.py:716-720`）。

因此多引用文档的结论是：

- **整单接受**：当且仅当签名算法通过策略、SignedInfo 签名数学验证通过、**每个**引用的摘要算法都通过策略、**每个**引用的摘要值都匹配、且引用数量符合 `expect_references`。
- **整单拒绝**：上述任一环节失败，整个 `verify()` 调用以异常告终；摘要策略是逐引用判定的，所以"引用 1 用 SHA-256、引用 2 用 SHA-1"的文档会因引用 2 触发 `InvalidInput` 而整单被拒，即使引用 1 完全合法。

另外，多引用时每个引用会在文档的独立副本上做变换（`verifier.py:704-705`，`len(references) > 1` 时深拷贝根节点），保证各引用的 enveloped-transform 等操作互不干扰。

## 4. 策略拒绝 vs 数学验签失败

两类失败通过**不同的异常类型**区分，调用方可以据此分流处理：

| 类别 | 异常类型 | 继承链 | 典型触发点 |
|---|---|---|---|
| 策略拒绝 | `InvalidInput` | `ValueError` + `SignXMLException`（`exceptions.py:30`） | `check_signature_alg_expected`（`verifier.py:413`）、`check_digest_alg_expected`（`verifier.py:409`）、未识别的算法 URI（`algorithms.py:51`）、HMACOutputLength 非法（`verifier.py:588-594`）等 |
| 数学验签失败 | `InvalidSignature` 及其子类 | `cryptography.exceptions.InvalidSignature` + `SignXMLException`（`exceptions.py:12`） | 签名值不匹配（`verifier.py:667`、`verifier.py:685`、`verifier.py:181`）、`InvalidDigest` 摘要失配（`verifier.py:750-751`）、`InvalidCertificate` 证书链/有效期失败 |

关键区分点：

- **`InvalidInput` 不是 `InvalidSignature` 的子类**。策略拒绝（"这个算法我不接受"）在异常类型上与密码学失败（"这个签名/摘要算出来不对"）完全分开。调用方 `except InvalidInput` 捕获的是配置/输入问题；`except InvalidSignature` 捕获的是密码学层面的不可信。
- **`InvalidDigest` 和 `InvalidCertificate` 是 `InvalidSignature` 的子类**（`exceptions.py:18`、`exceptions.py:24`）——摘要失配和证书失败在语义上都属于"签名不可信"，与签名值失配同一族。
- 判定顺序强化了这种区分：签名算法策略检查（`verifier.py:580`）在任何数学运算之前；摘要算法策略检查（`verifier.py:748`）在摘要比对之前。策略永远先于数学发声——一份文档不会"先算出摘要不匹配、再发现算法被禁"，而是先被策略拦下。
- 实际甄别建议：安全审计日志中，`InvalidInput`（含 "forbidden by configuration"）应记为策略命中，通常意味着对端使用了本应用未批准的算法；`InvalidSignature`/`InvalidDigest` 应记为潜在的篡改或密钥/数据不一致。两者不应混为一谈，尤其不应把策略拒绝当作"签名伪造"告警。

## 5. 判定点速查

| 判定点 | 位置 | 频率 | 失败异常 |
|---|---|---|---|
| 算法 URI 可识别性（枚举转换） | `algorithms.py:51`（`_missing_`） | 每次转换 | `InvalidInput` |
| 签名算法 ∈ `signature_methods` | `verifier.py:580` → `verifier.py:413` | 每签名一次 | `InvalidInput` |
| HMAC 密钥隐式收窄签名方法集 | `verifier.py:534-541` | 每次 `verify()` | `InvalidInput` |
| 摘要算法 ∈ `digest_algorithms` | `verifier.py:748` → `verifier.py:409` | 每引用一次 | `InvalidInput` |
| SignedInfo 签名数学验证 | `verifier.py:658-698` | 每签名一次 | `InvalidSignature` |
| 引用摘要值比对 | `verifier.py:750-751` | 每引用一次 | `InvalidDigest` |
| 引用数量 == `expect_references` | `verifier.py:712-714` | 每签名一次 | `InvalidSignature` |
| XAdES 证书摘要（不经策略） | `xades/xades.py:360-373` | 每证书一次 | `InvalidDigest` |
