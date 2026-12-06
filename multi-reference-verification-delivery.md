# 多引用验签结果的交付语义（multi-reference verification delivery）

针对"一份签章同时覆盖正文 + 多个附件、验签后调用方需把每段内容对应回原始引用"的场景，本文说明 SignXML 验签接口返回对象的数量与顺序、`Reference` 标识与已验证内容之间的映射方式、重复或缺失引用时可观察到的边界行为，并区分**数学验签成功**与**业务单据完整性**两个层面。

涉及源码：`signxml/verifier.py`（`XMLVerifier.verify` / `_verify_reference`）、`signxml/processor.py`（`_resolve_reference`）、`signxml/xades/xades.py`（`XAdESVerifier.verify`）。

## 1. 返回对象的数量和顺序

### 1.1 每个 Reference 产生一个 VerifyResult

`XMLVerifier.verify()` 在密码学验签（对 `SignedInfo` 的签名值校验）通过后，从**已验签的 SignedInfo 规范化字节**中重新解析出全部 `ds:Reference`，并逐一调用 `_verify_reference`，每个 Reference 产生恰好一个 `VerifyResult`（`signxml/verifier.py:700-710`）：

```python
verified_signed_info = self._fromstring(verified_signed_info_c14n)
verify_results: list[VerifyResult] = []
references = self._findall(verified_signed_info, "Reference")
for idx, reference in enumerate(references):
    root_to_verify = self._fromstring(self._tostring(root)) if len(references) > 1 else root
    verify_results.append(self._verify_reference(reference, idx, root_to_verify, ...))
```

要点：

- **数量** = `SignedInfo` 中 `ds:Reference` 元素的个数。正文一段 + N 个附件各一条引用时，返回 N+1 个结果。
- **顺序** = Reference 元素在 `SignedInfo` 中的**文档顺序**（即签名者写入的顺序），与被引用内容在业务单据中的位置无关，也与 URI 的字典序无关。调用方按下标 `results[i]` 对应 SignedInfo 中第 i 条 Reference。
- 多引用时每条引用都在**输入文档的独立副本**上解析与做变换（`verifier.py:705`），因为 enveloped 变换会从树中摘除 `ds:Signature`，前一条引用的处理不能污染后一条。
- 所有 `VerifyResult` 共享同一份 `signature_xml`（签名元素副本）和同一个 `signature_key`（PEM 公钥或 HMAC 密钥字节，`verifier.py:763-766`）；只有 `signed_data` / `signed_xml` 随引用不同而不同。

### 1.2 单个对象还是列表，由 expect_references 决定

返回类型由 `SignatureConfiguration.expect_references` 控制（`verifier.py:712-720`）：

| 配置 | 引用数不匹配时 | 返回类型 |
|---|---|---|
| `expect_references=1`（默认） | 抛 `InvalidSignature("Expected to find 1 references, but found N")` | 单个 `VerifyResult`（非列表） |
| `expect_references=k`（整数） | 抛 `InvalidSignature`，消息含期望/实际数量 | `list[VerifyResult]`，长度 k |
| `expect_references=True`（非整数） | 不检查，任意数量均可 | `list[VerifyResult]`（即使只有 1 条也是列表） |

注意**数量检查发生在所有引用逐一验完之后**（`verifier.py:712`）。因此若引用数不符且其中某条引用摘要也不匹配，调用方先看到的是 `InvalidDigest` 而不是数量错误。数量不匹配本身被归类为 `InvalidSignature`（验签失败），不是 `InvalidInput`。

XAdES 场景下 `XAdESSignatureConfiguration.expect_references` 默认为 3（数据引用 + KeyInfo 引用 + SignedProperties 引用，`xades/xades.py:62`），且 `XAdESVerifier.verify()` 恒返回列表；若结果退化为单个对象（即只配了 1 条引用）会直接抛 `InvalidInput("Expected to find multiple references in signature")`（`xades/xades.py:435-455`）。

## 2. Reference 标识与已验证内容的映射

### 2.1 VerifyResult 不携带 URI——映射靠位置

`VerifyResult` 只有四个字段（`verifier.py:121-141`）：`signed_data`（变换+规范化后的签名字节）、`signed_xml`（该字节重新解析出的 XML，解析失败或非 XML 时为 `None`）、`signature_xml`、`signature_key`。**没有 URI / Id 字段**。

因此"第 i 段已验证内容 ↔ 原始 Reference"的映射规则是：

> `verify()` 返回列表的下标 i，对应 `SignedInfo` 中第 i 个 `ds:Reference` 元素（文档顺序）。URI 只出现在该 Reference 元素的 `URI` 属性上，调用方若需要按 URI 归位，应自行从 `signature_xml`（或原始单据）的 `SignedInfo/Reference` 序列中按同一顺序读取 `URI` 属性，与结果列表按下标对齐。

URI 在验签路径中唯一自动浮出的地方是**摘要不匹配时的异常消息**：`InvalidDigest(f"Digest mismatch for reference {index} ({reference.get('URI')})")`（`verifier.py:750-751`），同时给出下标和 URI。

### 2.2 URI 如何解析成内容

`_resolve_reference`（`processor.py:164-188`）的解析规则：

| Reference URI | 解析行为 |
|---|---|
| 缺失（无 URI 属性） | `InvalidInput("References without URIs are not supported")` |
| `""`（空串） | 整个文档根节点（enveloped 签名典型用法） |
| `#xpointer(...)` | `InvalidInput`，不支持 |
| `#<id>` | 在文档内按 `id_attributes`（默认依次试 `Id`、`ID`、`id`、`xml:id`；可用 `verify(id_attribute=...)` 指定单一属性名）做 XPath 查找，唯一命中即返回该元素 |
| 其他（外部 URI，detached） | 仅在调用方提供 `uri_resolver` 时由其解析；否则 `InvalidInput("External URI dereferencing is not configured")` |

解析出的载荷再经 `Transforms`（enveloped、base64、各种 c14n）处理并做摘要比对（`_verify_reference`，`verifier.py:722-767`）。返回给调用方的 `signed_xml` 是**从规范化字节重新解析出的干净树**——注释被剥离、文本节点已合并——这是"see what is signed"原则的实现：调用方只能信任返回值，不应回到原始文档里按 Id 自取内容（`verifier.py:443-474` 的文档注释明确强调了这一点）。

对同文档引用（`URI=""` 或以 `#` 开头），注释在应用变换前即被剥离（`verifier.py:739-741`）。`signed_xml is None` 表示该引用的签名载荷不是可解析的 XML（例如经 base64 变换的二进制附件），此时只有 `signed_data` 字节可信。

### 2.3 XAdES 的额外映射

`XAdESVerifier.verify()` 在列表中定位 `signed_xml.tag == SignedProperties` 的那一项，把它替换为带 `signed_properties` 字段的 `XAdESVerifyResult`（其余项保持普通 `VerifyResult`），并额外校验签名时间、证书摘要、签名策略（`xades/xades.py:458-480`）。若没有任何一项是 SignedProperties，抛 `InvalidInput("Expected to find a xades:SignedProperties element")`。

## 3. 重复或缺失引用时的可观察边界

验签是**全有或全无**的：任何一条引用出问题都抛异常，不会返回部分结果列表。可观察行为如下：

### 3.1 重复

- **重复的 Reference（两条引用指向同一 URI）**：允许。每条引用独立解析、独立算摘要、各产生一个 `VerifyResult`，两个结果内容相同；`expect_references` 计数把两条都算进去。没有去重逻辑。
- **文档内 Id 撞车（多个元素带相同 Id 值，`#id` 解析到多个节点）**：抛 `InvalidInput(f"Ambiguous reference URI {uri} resolved to {len(results)} nodes")`（`processor.py:177-178`）。注意这是按单个 id 属性名判定的：查找按 `Id`→`ID`→`id`→`xml:id` 顺序短路，若 `Id="x"` 唯一命中即返回，即使另一元素带 `ID="x"` 也不会报歧义。
- **重复 Id 的签发侧**：签名者若对同一 URI 签两次，验签侧无法也无意识别这是"同一个附件"——业务层若需要附件唯一性，须自行按 URI 列表判重。

### 3.2 缺失

- **Reference 指向的 Id 在文档中不存在**：`InvalidInput(f"Unable to resolve reference URI: {uri}")`（`processor.py:181`）。即"签章里声明了某附件、但单据里找不到该附件"是硬失败，不是跳过。
- **外部 URI 未配置 `uri_resolver`**：`InvalidInput("External URI dereferencing is not configured: {uri}")`；resolver 返回 `None` 时同样报无法解析（`processor.py:183-187`）。
- **单据里存在未被任何 Reference 覆盖的附件**：**完全不可观察**。验签器不扫描"文档里还有哪些元素没被签到"，未签内容静默忽略，返回值里根本不含它。这正是业务完整性层面的缺口（见第 4 节）。
- **引用数与 `expect_references` 不符**：所有引用验完后抛 `InvalidSignature("Expected to find {expected} references, but found {actual}")`（`verifier.py:712-714`）。
- **Manifest 引用**：`ds:Manifest` 无论在输入文档还是解析出的引用载荷中出现，都抛 `InvalidInput("XMLDSig Manifest elements are not supported")`（`verifier.py:333-335`、`processor.py` 调用点），间接引用链不被支持。

### 3.3 异常类型谱系

- `InvalidInput`（继承 `ValueError`）：输入结构/配置问题——引用无法解析、歧义 Id、不支持的变换、算法被配置禁止等。属于"这份单据根本没法验"。
- `InvalidSignature` / `InvalidDigest` / `InvalidCertificate`：密码学层面的失败——签名值不匹配、某条引用摘要不匹配、证书链/有效期问题。`InvalidDigest` 是 `InvalidSignature` 的子类（`exceptions.py:18-20`）。
- 业务代码可以用 `except InvalidInput` 与 `except InvalidSignature` 区分"格式/解析问题"与"验签失败"。

## 4. 数学验签成功 ≠ 业务单据完整

`verify()` 不抛异常，仅保证以下三点全部成立：

1. **签名值有效**：`SignatureValue` 对规范化 `SignedInfo` 在指定密钥/证书下验签通过（且证书链、有效期、算法白名单等配置断言全部满足）；
2. **每条已声明引用完整**：`SignedInfo` 里每一条 Reference 都能解析到内容，且变换后的摘要与 `DigestValue` 一致；
3. **引用集合本身防篡改**：Reference 列表（含 URI、Transforms、DigestValue）在 `SignedInfo` 内，被签名值整体覆盖，攻击者无法增删或改指引用而不破坏签名。

它**不保证**：

- **覆盖完整性**：单据中是否存在未被任何 Reference 指向的附件/段落。签名者（或控制签名请求的对方）可以选择只签正文、不签附件，验签照样通过。`expect_references=k` 只能断言"签了 k 段"，不能断言"这 k 段就是业务要求的那 k 段"。
- **标识对应**：哪个 `VerifyResult` 是正文、哪个是某号附件，库不回答——结果里没有 URI 字段，须调用方按下标与 `SignedInfo/Reference` 顺序自行对齐（见 2.1）。
- **语义正确性**：签的是不是"正确"的正文、附件内容是否符合业务预期，属于"see what is signed"原则下调用方的职责。

因此业务侧推荐做法：

1. 用 `SignatureConfiguration(expect_references=...)` 钉死期望的段数（正文 + 附件数），不要用默认的 1，否则多引用签名会直接报数量不符；
2. 验签通过后，从 `signature_xml` 的 `SignedInfo` 按文档顺序读出 `Reference/@URI` 列表，与返回的 `VerifyResult` 列表按下标一一配对，建立"URI → 已验证内容"的映射；
3. 将该 URI 集合与业务要求的引用集合（正文 Id + 全部附件 Id）做**双向比对**——既防缺失（业务要求的没被签），也防多余/重复；
4. 后续处理只使用 `VerifyResult.signed_xml` / `signed_data`，绝不回到原始输入文档按 Id 取数。

一句话总结：SignXML 交付的是"**签名者声明的每一段内容都真实未被篡改**"的数学保证，按 SignedInfo 顺序逐段交付；"**这些段恰好构成一份完整的业务单据**"是调用方必须自己完成的判断。
