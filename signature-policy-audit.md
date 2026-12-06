# XAdES 签名策略验证审计报告

**审计对象**：signxml（分支 `task/850`，基线 v5.4.0）
**审计范围**：XAdES `SignaturePolicyIdentifier` 的签署与验证路径，区分"文档签名数学上有效"与"签署者显式采用了预期的 XAdES 签署策略"
**核对方式**：源码逐行核对 + 运行时实证（独立 venv，`python -I` 执行探针，fixture 路径以参数传入）+ 项目自带测试套件（6 项 XAdES 测试全部通过）
**涉及文件**：`signxml/xades/xades.py`、`signxml/verifier.py`、`signxml/processor.py`、`signxml/exceptions.py`、`signxml/xades/schemas/XAdES*.xsd`

---

## 1. 结论摘要（先给判定边界）

signxml 把两件事实现为**两个独立的、由调用方显式开关的检查层**：

| 层面 | 由谁保证 | 触发条件 | 失败异常 |
|---|---|---|---|
| 文档签名的数学有效性（`SignatureValue` 密码学校验 + 各 `Reference` 摘要 + 证书链） | `XMLVerifier.verify()`，始终执行 | 无条件，每次验证都跑 | `InvalidSignature` / `InvalidDigest` / `InvalidCertificate` |
| 签署者显式采用了预期策略（策略标识、算法、摘要三项逐一比对） | `XAdESVerifier._verify_signature_policy()`，**可选** | 仅当调用方传入 `expect_signature_policy`（非 `None`） | `InvalidInput` |

关键事实：**验证器内部不存在任何"默认期望策略"，也不会把 `SignaturePolicyImplied`（隐含策略）解释成任何具体承诺。** 不传 `expect_signature_policy` 时，签名里携带的策略块被整体跳过——此时返回成功只代表数学有效性，不代表策略相符。隐含策略在显式要求策略时，与"策略完全缺省"走同一条失败路径。

---

## 2. 数据结构与签署侧事实

### 2.1 策略载体 `XAdESSignaturePolicy`（`signxml/xades/xades.py:73-78`）

```python
@dataclass(frozen=True)
class XAdESSignaturePolicy:
    Identifier: str
    Description: str
    DigestMethod: DigestAlgorithm
    DigestValue: str
```

四个字段均由调用方原样提供。库**不下载、不读取、不哈希任何策略文档**：`DigestValue` 是调用方预先算好后直接写入的字符串，签名侧没有任何代码去取得策略文档本体并计算其摘要。

### 2.2 签署侧只产出显式策略，从不产出隐含策略（`xades.py:268-285`）

`XAdESSigner.add_signature_policy_identifier()` 的第一行就是 `if self.signature_policy is not None:`：

- 不传 `signature_policy` → **根本不生成** `SignaturePolicyIdentifier` 元素（即"策略缺省"）；
- 传入策略 → 生成的是 `SignaturePolicyIdentifier/SignaturePolicyId/...` 显式结构，包含 `SigPolicyId/Identifier`、`SigPolicyId/Description`、`SigPolicyHash/DigestMethod`、`SigPolicyHash/DigestValue`；
- 签署侧**没有任何分支会生成 `SignaturePolicyImplied`**（实证 C 节确认产出文档中该元素不存在）。

因此，signxml 自己签出的签名只有"显式策略"或"无策略元素"两种形态；`SignaturePolicyImplied` 只可能出现在外部（互操作）签名里。

### 2.3 策略块处于被签名覆盖区

`SignaturePolicyIdentifier` 位于 `SignedProperties/SignedSignatureProperties` 下，而 `SignedProperties` 通过一条 `Type="http://uri.etsi.org/01903#SignedProperties"` 的 `ds:Reference` 被纳入签名（`xades.py:191-193`）。所以事后篡改策略块会先破坏该 Reference 的摘要（见实证 D）。但这只保证"策略块未被篡改"，不等于"策略符合验证方预期"——后者仍需调用方主动声明期望策略。

### 2.4 Schema 对两种形态的定义（`schemas/XAdES.xsd:245-250`）

```xsd
<xsd:complexType name="SignaturePolicyIdentifierType">
  <xsd:choice>
    <xsd:element name="SignaturePolicyId" type="SignaturePolicyIdType"/>
    <xsd:element name="SignaturePolicyImplied"/>
  </xsd:choice>
</xsd:complexType>
```

`SignaturePolicyId` 与 `SignaturePolicyImplied` 是二选一。注意 `SignaturePolicyIdentifier` 本身 `minOccurs="0"`（`XAdES.xsd:161`），即整个元素可缺省。Schema 允许三种形态：缺省、显式 `SignaturePolicyId`、空的 `SignaturePolicyImplied`。

---

## 3. 验证侧：策略标识、算法、摘要的比较位置

全部比较集中在唯一方法 `XAdESVerifier._verify_signature_policy()`（`xades.py:396-417`），由 `_verify_signed_properties()`（`xades.py:419-426`）在 `self.expect_signature_policy is not None` 时调用。

### 3.1 进入条件（`xades.py:422-425`）

```python
if self.expect_signature_policy is not None:
    self._verify_signature_policy(
        verify_result=verify_result, expect_signature_policy=self.expect_signature_policy
    )
```

`expect_signature_policy` 来自 `XAdESVerifier.verify()` 的同名关键字参数，默认 `None`（`xades.py:432`、`452`）。**默认即跳过策略比对，没有库级默认策略。**

### 3.2 三项逐一比较的精确位置与判定

方法首先用 `self._find(...)` 定位 `xades:SignaturePolicyIdentifier/xades:SignaturePolicyId`（`xades.py:398-400`）。`_find` 在找不到节点时抛 `InvalidInput`（`processor.py:114-123`）。这一点决定了隐含策略的命运（见第 4.2 节）。

| # | 比较项 | 代码位置 | 比较方式 | 不一致时 |
|---|---|---|---|---|
| 1 | 策略标识 `Identifier` | `xades.py:401-407` | `identifier.text != expect.Identifier`，**原始文本逐字符相等**，不去空白、不处理 `Qualifier` 属性 | `InvalidInput("Expected to find signature policy identifier ..., but found ...")` |
| 2 | 摘要算法 `DigestMethod` | `xades.py:408-414` | 把文档中的算法 URI 经 `DigestAlgorithm(...)` 枚举化后，与 `expect.DigestMethod` 做**枚举相等**比较 | `InvalidInput("Expected to find signature digest algorithm ..., but found ...")` |
| 3 | 策略摘要 `DigestValue` | `xades.py:415-417` | 两侧分别 `b64decode(...)` 后做**字节相等**比较 | `InvalidInput("Digest mismatch for signature policy hash")` |

实证（C3/C4/C5）逐条复现了三种失败消息。

### 3.3 比较中被忽略的字段与元素

- **`Description` 不参与比较**：数据结构里有该字段，签署时也写入，但 `_verify_signature_policy` 从不读取它。实证 C6 中仅 `Description` 不同、其余三项一致的期望策略**验证通过**。
- **`SigPolicyQualifiers`（含 `SPURI`、`SPUserNotice` 等）整体被忽略**：方法没有任何对该子树的引用。实证 F 中携带 `ds:Transforms` + `SPURI` 限定符的互操作签名，仅凭标识/算法/摘要三项匹配即通过。
- **`Identifier` 上的 `Qualifier` 属性（如 `OIDAsURN`）被忽略**：只比较元素文本。
- 库不解析 `SPURI`、不抓取策略文档、不复算策略哈希；它只核对"签名里写的哈希值"与"调用方给的期望值"是否字节相同。

### 3.4 异常类型的语义提示

三项策略不符抛的都是 `InvalidInput`（继承自 `ValueError`，见 `exceptions.py:30-31`），**而不是** `InvalidSignature`/`InvalidDigest`。这与签名数学失败（`InvalidSignature` 体系，`exceptions.py:12-27`）在类型上明确区分：策略不符被建模为"输入不满足调用方声明的前置约束"，而非"密码学签名断裂"。注意第 3 项虽名为 "Digest mismatch"，但抛出的仍是 `InvalidInput`，与 Reference 摘要失败用的 `InvalidDigest`（`verifier.py:750-751`）不是同一类型。

### 3.5 检查在整体流程中的次序（`xades.py:428-474` 与 `verifier.py:563-720`）

一次 `XAdESVerifier.verify()` 的实际顺序：

1. 解析、拒绝 Manifest/DTD/实体；
2. **Schema 校验**（`validate_schema=True` 默认开启，`verifier.py:570-571`）——结构缺失（如缺 `SigPolicyHash`）在此先抛 `etree.DocumentInvalid`；
3. 签名算法/摘要算法白名单、`SignatureValue` 密码学校验（`verifier.py:658-667`）；
4. 证书链与有效期校验；
5. 各 `Reference` 摘要校验（`verifier.py:750-751`，失败抛 `InvalidDigest`）；
6. 回到 XAdES 层：`_verify_cert_digests()`（`xades.py:375-394`），然后**才**在期望策略非空时做策略三项比对（`xades.py:422-425`）。

含义：策略比对是整条链的**末端可选关卡**。能走到策略比对，说明前面的数学与摘要检查已全部通过；反之，数学层不过时会先抛 `InvalidSignature`/`InvalidDigest`，根本到不了策略比对（实证 E1/E2）。

---

## 4. 三种场景下验证器分别能返回什么

以下结论均经运行时实证（探针 A–I），并与 `test/test.py:2053-2064` 的 `test_expected_signature_policy_requires_explicit_policy` 相互印证。

### 4.1 场景一：策略缺省（签名中无 `SignaturePolicyIdentifier`）

代表 fixture：`test/xades/xades-extended-t.xml`（grep 确认 0 处 `SignaturePolicy`）。

| 调用方式 | 结果 |
|---|---|
| `XAdESVerifier.verify(...)`，**不传** `expect_signature_policy` | **成功返回** `list[VerifyResult]`，其中一项为 `XAdESVerifyResult`（含 `signed_properties`）。仅证明数学/证书/摘要有效，**不产生任何策略结论** |
| `XAdESVerifier.verify(..., expect_signature_policy=P)` | **抛 `InvalidInput`**：`Expected to find XML element SignaturePolicyIdentifier/xades:SignaturePolicyId ...` |
| 底层 `XMLVerifier.verify(...)`（不经 XAdES 层） | **成功返回**，纯数学层完全不感知 XAdES 策略 |

### 4.2 场景二：隐含策略 `SignaturePolicyImplied`（不可当作显式承诺）

代表 fixture：`test/xades/xades-extended-epes.xml`，其策略块为自闭合的 `<xades:SignaturePolicyImplied/>`，**不含任何 Identifier/算法/摘要**。

| 调用方式 | 结果 |
|---|---|
| `XAdESVerifier.verify(...)`，**不传** `expect_signature_policy` | **成功返回**（数学有效）。验证器不会去"解读"隐含策略代表什么 |
| `XAdESVerifier.verify(..., expect_signature_policy=P)` | **抛 `InvalidInput`**，消息与场景一**完全相同**：找不到 `SignaturePolicyId` |
| 底层 `XMLVerifier.verify(...)` | **成功返回** |

为什么与"缺省"同路径：`_verify_signature_policy` 用的 XPath 是 `.../SignaturePolicyIdentifier/xades:SignaturePolicyId`（`xades.py:398-400`），而隐含策略文档里该位置只有 `SignaturePolicyImplied`、没有 `SignaturePolicyId`，`_find(require=True)` 直接报缺失。**代码中没有任何针对 `SignaturePolicyImplied` 的特判分支**——它不会被映射成某个默认 OID，也不会被宽宏地视为"满足任意期望"。这正是"不把隐含策略当成显式承诺"的代码级保证，且由维护者测试用同一正则 `SignaturePolicyId` 同时锁定 absent 与 implied 两种失败（`test.py:2054-2063`）。

### 4.3 场景三：仅文档签名数学上有效（携带显式策略但与预期不符，或携带任意策略而验证方未声明预期）

实证 H 构造了一个数学完全有效、内嵌 `urn:actual:embedded:policy` 显式策略的签名，再用期望 `urn:sbr:signature-policy:xml:2.0` 去验：

| 调用方式 | 结果 |
|---|---|
| 底层 `XMLVerifier.verify(...)` | **成功返回**——数学/Reference 摘要/证书全部通过，它不读取 XAdES 策略 |
| `XAdESVerifier.verify(...)`，不传期望策略 | **成功返回**——XAdES 属性（签名证书摘要等）照常校验，但策略块被跳过 |
| `XAdESVerifier.verify(..., expect_signature_policy=不同策略)` | **抛 `InvalidInput`**：`Expected to find signature policy identifier urn:sbr:..., but found urn:actual:embedded:policy` |

由此得到审计上最重要的区分：

- **"数学有效"是一个可独立成立的结论**：即使策略不符，`XMLVerifier` 层、以及未声明期望策略的 `XAdESVerifier` 仍会返回成功结果。
- **"采用了预期策略"是一个需要验证方主动主张才能得到的结论**：只有传入与签名内嵌策略在 Identifier、DigestMethod、DigestValue 三项上**全部相等**的 `expect_signature_policy`，且无任何异常时，才能确认显式策略承诺相符（实证 C1）。
- 成功路径返回的 `XAdESVerifyResult`（`xades.py:87-94`）只有 `signed_data / signed_xml / signature_xml / signature_key / signed_properties` 五个字段，**没有专门的策略字段或策略匹配标志位**（实证 I）。调用方若想在"未传期望策略"时自行检查策略，只能手动遍历 `signed_properties` 原始 XML 树——库不会替它给出"策略已确认"的信号。

### 4.4 边界与篡改情形补充

- **篡改已签名的策略块**（实证 D，改 `Identifier` 文本）：在到达策略比对前，`SignedProperties` 那条 Reference 的摘要先失败，抛 `InvalidDigest("Digest mismatch for reference 1 ...")`；无论是否声明期望策略都失败。说明策略块的完整性由 XML 签名摘要兜底，但这不能替代显式策略匹配。
- **篡改 `SignatureValue`**（实证 E）：数学层先抛 `InvalidSignature("Signature verification failed: ...")`，与是否声明策略无关。
- **结构不合规（有 `SignaturePolicyId` 但缺 `SigPolicyHash`）**：默认 `validate_schema=True` 时先抛 `lxml.etree.DocumentInvalid`；即使关闭 schema 校验，一旦声明期望策略，`_find` 取 `SigPolicyHash` 时抛 `InvalidInput("Expected to find XML element SigPolicyHash ...")`（实证 G1）；不声明期望策略则跳过并成功（G2）。

---

## 5. 审计意见与使用约束

1. **默认配置只担保数学有效性，不担保策略。** 审批归档若需要"签署者采用了指定 XAdES 策略"这一结论，**必须**在调用 `XAdESVerifier.verify()` 时显式传入与归档要求一致的 `expect_signature_policy`，并以"无异常返回"作为策略相符的唯一凭据；不传该参数得到的成功结果不得登记为策略相符。
2. **隐含策略不能登记为显式承诺。** `SignaturePolicyImplied` 不含任何可核对的标识/算法/摘要，signxml 在显式要求策略时对其按"缺失"处理（`InvalidInput`）。归档系统若遇到隐含策略签名，应记录为"签署者未给出可验证的显式策略标识"，而非套用任何默认策略 OID。
3. **策略摘要并非对策略文档的实时复核。** 库只比对签名内嵌哈希与调用方提供的期望值，不下载 `SPURI`、不复算。需要端到端确认策略文档内容的归档流程，应在库外自行取得策略文档并按声明的 `DigestMethod` 独立复算，再把结果作为 `DigestValue` 传入。
4. **`Description` 与 `SigPolicyQualifiers` 不构成承诺证据。** 它们可被任意填写而不影响验证结果；策略身份的法定锚点仅为 `Identifier` + `DigestMethod` + `DigestValue` 三项。
5. **异常类型可用于机读区分失败性质。** `InvalidSignature`/`InvalidDigest`/`InvalidCertificate` 表示数学或信任链失败；策略不符统一为 `InvalidInput`。归档工作流不应把二者混为同一种"签名无效"。
6. **成功结果中无策略标志位。** `XAdESVerifyResult` 不回传结构化策略结论；策略相符这一事实只存在于"调用方传入了期望策略且验证未抛异常"这一过程性条件中，审计留痕应在调用侧记录所用的期望策略值。

---

## 附录 A：关键代码索引

| 事实 | 位置 |
|---|---|
| 策略数据结构（4 字段） | `signxml/xades/xades.py:73-78` |
| 签署侧仅生成显式策略、可为空、绝不生成 Implied | `signxml/xades/xades.py:268-285` |
| 策略块纳入签名的 Reference | `signxml/xades/xades.py:191-193` |
| 期望策略开关与默认 `None` | `signxml/xades/xades.py:422-425`、`432`、`452` |
| Identifier 比较 | `signxml/xades/xades.py:401-407` |
| DigestMethod 比较 | `signxml/xades/xades.py:408-414` |
| DigestValue 比较 | `signxml/xades/xades.py:415-417` |
| 缺失节点抛 `InvalidInput` 的 `_find` | `signxml/processor.py:114-123` |
| 数学签名校验 | `signxml/verifier.py:658-667` |
| Reference 摘要校验（`InvalidDigest`） | `signxml/verifier.py:750-751` |
| 异常类型层级 | `signxml/exceptions.py:12-31` |
| Schema 二选一定义 | `signxml/xades/schemas/XAdES.xsd:245-250` |
| 维护者测试：absent 与 implied 同失败 | `test/test.py:2053-2064` |

## 附录 B：实证探针与复现方式

探针脚本位于 `/tmp/policy-probe/probe.py`、`probe2.py`（独立目录，不接触 fixture 目录内的可执行内容），以 `/tmp/signxml-venv/bin/python -I` 运行，fixture 路径作为参数读取。覆盖：A 策略缺省、B 隐含策略、C 显式策略往返及三类不符 + Description 忽略、D 篡改策略块、E 篡改签名值、F 限定符/SigPolicyStore 忽略、G 关闭 schema 后的降级、H 数学有效但策略不符的分层、I 返回结构无策略字段。项目测试复现：`python -m pytest test/test.py -k "XAdES or xades or policy"`，结果 6 passed。
