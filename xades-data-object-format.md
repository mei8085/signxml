# XAdES `DataObjectFormat` 的实现分析：绑定、辨认与验证证据范围

本文基于当前工作区（`task/868`，v5.4.0）的源码与实测行为，分析 SignXML 对 XAdES
`DataObjectFormat` 的生成与验证。核心结论：

1. `DataObjectFormat` 的 `ObjectReference` **必须** 绑定到某个 `ds:Reference` 的 `Id`，
   而不是绑定到"数据对象"本身，更不能由"附件数量"推导。
2. 一个 `DataObjectFormat` 只对应 `SignedInfo` 里的**一个** `Reference`。同一附件被多个
   `Reference` 覆盖时，只能用 `Reference/@Id` 逐个辨认，不能按顺序、数量或 URI 去重后猜测。
3. 验证侧 SignXML **完全不解释** `DataObjectFormat`：不检查 `ObjectReference` 是否能解析、
   不检查它指向的是不是 `ds:Reference`、也不比对 `MimeType` 与实际负载。格式声明唯一的
   可信证据是"它位于被签名保护的 `SignedProperties` 中"；是否能据此断言某份数据的格式，
   必须由调用方按引用关系自行核对。

---

## 1. 实现位置与数据流

生成侧 (`signxml/xades/xades.py`)：

- 配置对象 `XAdESDataObjectFormat`（第 81–84 行）只有 `Description` 和 `MimeType` 两个字段，
  默认值为 `"Default XAdES payload description"` / `"text/xml"`。
- `XAdESSigner.__init__` 在未传入 `data_object_format` 时**无条件**替换为默认对象
  （第 146–148 行），并把 `add_data_object_format` 注册进
  `signed_data_object_properties_annotators`（第 141–143 行）。
  因此 **每一个** `XAdESSigner` 生成的签名都恰好携带一个 `DataObjectFormat`，
  哪怕调用方从未配置过它——`text/xml` 是一个常量声明，不是对负载的探测结果。
- `_build_xades_ds_object`（第 163–194 行，作为 signature annotator 运行）构造
  `SignedProperties/SignedDataObjectProperties`，调用 annotator 生成 `DataObjectFormat`，
  然后才把 `SignedProperties` 和 `KeyInfo` 的 `Reference` 追加到 `SignedInfo`
  （`_add_reference_to_signed_info`，第 196–206 行）。
- 实际写 `DataObjectFormat` 的是 `add_data_object_format`（第 301–315 行）：

```python
def add_data_object_format(self, signed_data_object_properties, sig_root, signing_settings):
    signed_info = self._find(sig_root, "ds:SignedInfo")
    reference = self._find(signed_info, "ds:Reference")          # ← 只取第一个 Reference
    if "Id" not in reference.attrib:
        reference.set("Id", f"SignXMLReference{self._get_token()}")   # ← 按需补 Id
    data_object_format = SubElement(
        signed_data_object_properties,
        xades_tag("DataObjectFormat"),
        nsmap=self.namespaces,
        ObjectReference=f"#{reference.get('Id')}",               # ← 绑定到 Reference 的 Id
    )
    description = SubElement(data_object_format, xades_tag("Description"), ...)
    description.text = self.data_object_format.Description
    mime_type = SubElement(data_object_format, xades_tag("MimeType"), ...)
    mime_type.text = self.data_object_format.MimeType
```

时序很重要（`signxml/signer.py`）：

- `XMLSigner.sign` 先调用 `_build_sig` 生成 `SignedInfo` 中的所有数据 `Reference`
  （第 493–533 行）；此时 `Reference` 只有 `URI`，没有 `Id`。
- 随后按注册顺序调用 `signature_annotators`（第 294 行），`_build_xades_ds_object`
  在这一步才给首个 `Reference` 补 `Id` 并写 `DataObjectFormat`。
- 最后才对 `SignedInfo` 做 c14n 并计算/写入 `SignatureValue`（第 296–312 行）。

所以"给 `Reference` 补 `Id`"发生在签名之前，**`Reference/@Id` 与
`DataObjectFormat/@ObjectReference` 这对绑定本身也受签名保护**。这一点与常见的
"后补属性导致签名失效"陷阱不同，这里不会。

`SignedProperties` 自身的完整性由 `_add_reference_to_signed_info(...,
Type="http://uri.etsi.org/01903#SignedProperties")`（xades.py 第 191–194 行）生成的
`Reference` 的 `DigestValue` 覆盖，因此 `DataObjectFormat` 的文本（`Description`、
`MimeType`、`ObjectReference`）都在签名认证范围内。

---

## 2. 声明与 `Reference` 的绑定

### 2.1 绑定的规范含义

`DataObjectFormatType`（`signxml/xades/schemas/XAdES01903v132-201506.xsd` 第 320–330 行，
与 `XAdES.xsd` 第 293–302 行一致）：

```xml
<element name="DataObjectFormat" type="DataObjectFormatType"/>
<complexType name="DataObjectFormatType">
  <sequence>
    <element name="Description" type="xsd:string" minOccurs="0"/>
    <element name="ObjectIdentifier" type="ObjectIdentifierType" minOccurs="0"/>
    <element name="MimeType" type="xsd:string" minOccurs="0"/>
    <element name="Encoding" type="xsd:anyURI" minOccurs="0"/>
  </sequence>
  <attribute name="ObjectReference" type="xsd:anyURI" use="required"/>
</complexType>
```

需要注意的 schema 层面事实：

- `ObjectReference` 是**必需属性**，但类型是 `xsd:anyURI`（XML Schema 1.0 允许空串），
  因此 schema 校验只能保证"属性存在"，不能保证"指向一个存在的 `ds:Reference`"。
- `SignedDataObjectPropertiesType` 允许 `DataObjectFormat` 出现 0..n 次
  （同文件第 175–183 行）：一个签名可以有多条格式声明，每条各绑定一个 `Reference`。
- `ds:Reference/@Id` 的类型是 `ID`（`signxml/schemas/xmldsig-core-schema.xsd` 第 99–108 行），
  所以规范形态的绑定是 `ObjectReference="#<Reference/@Id>"`——一个同文档 URI 片段。

XAdES 规范（ETSI EN 319 132-1 / W3C XAdES）把 `ObjectReference` 定义为
"指向相应 `ds:Reference` 的 URI"。**绑定对象是 `ds:Reference` 元素，不是被引用的数据节点**。
由此推论：

- 若 `Reference` 没有 `Id`，就无从绑定；SignXML 的做法是自动补一个
  `SignXMLReference<随机 token>`（`_get_token`，xades.py 第 155–161 行）。
- `Reference/@URI` 与数据节点的关系是另一层解析：`_resolve_reference`
  （`signxml/processor.py` 第 164–187 行）按 `id_attributes`（默认 `Id`、`ID`）把
  `#id` 解析为数据节点。`DataObjectFormat` 不直接指向该节点。
- 绑定是 1:1 指向 `Reference` 元素，但 1 个 `Reference` 可覆盖一个数据对象；
  同一数据对象可以出现在多个 `Reference` 下（见第 3 节）。

### 2.2 实现层面的绑定选择

`add_data_object_format` 用 `self._find(signed_info, "ds:Reference")` 取**文档顺序第一条**
`Reference`。在正常路径上这是安全的，因为：

- 数据引用由 `_build_sig` 先创建；
- XAdES 的 `SignedProperties`/`KeyInfo` 引用由同一个 annotator 稍后追加
  （xades.py 第 189–194 行），此时还不在 `SignedInfo` 里。

因此"第一条 = 第一条数据引用"。但这是**隐式约定**，不是显式校验：

- `reference_uri=[]` 时，`_build_sig` 没有生成任何 `Reference`，annotator 中
  `_find(..., require=True)` 抛出 `InvalidInput`
  （实测：`Expected to find XML element Reference in ... SignedInfo`）。
- detached + `signature_properties` 且只有 `#prop` 这一条引用时，
  第一条 `Reference` 是 `SignatureProperties`（`URI="#prop"`），
  `DataObjectFormat` 被错误地绑定到它——指向的是签名属性容器，而非数据对象
  （实测输出 `ObjectReference="#SignXMLReference..."` 对应 `URI="#prop"`）。
- 实现没有按 `Reference/@Type`（如 `...01903#SignedProperties`、`#Object`、
  `#Manifest`）或 `Reference/@URI` 过滤"哪些引用是数据对象"。

即：**"绑定对象不能靠附件数量猜"在实现里体现为"只认证第一条 Reference"**。
多数据对象场景下其余数据引用不会被声明。

---

## 3. 单附件多引用时的辨认方法

### 3.1 为什么不能按附件数量猜

XAdES 中"数据对象"与"`Reference`"不是一一对应的：

- 一个负载节点可以被多个 `Reference` 引用（不同 URI、不同 `Transforms`、
  甚至同一 URI 重复出现）；
- 一份签名里还有 `SignedProperties`、`KeyInfo`、`SignatureProperties`、
  `Manifest` 等非数据引用；
- `DataObjectFormat` 是"每个 `Reference` 一份"的声明，而不是"每个附件一份"。

SignXML 的 `MimeType` 来自 signer 级别的单个 `XAdESDataObjectFormat` 配置
（xades.py 第 126、146–148 行），**与本次 `sign` 的引用数量、附件数量都无关**。
实测：

- 一个 XML 附件、`reference_uri=["#a1","#b1","#c1"]`（3 条数据引用）→ 输出
  **1 条** `DataObjectFormat`，只绑定到 `#a1` 那条 `Reference` 的 `Id`；
- `reference_uri=["#a1","#a1"]`（同一节点两次）→ 2 条数据引用，仅第一条有 `Id`
  且只有它被 `DataObjectFormat` 覆盖；第二条既无 `Id` 也无声明；
- enveloping 纯文本负载（`ds:Object/@Id="object"`）→ 仍是
  `MimeType="text/xml"`（默认常量）。含控制字符的二进制作为文本负载会先被 lxml
  拒绝（`ValueError: All strings must be XML compatible`），这是签名阶段的问题，
  与 MIME 推断无关；但即便能签，MIME 也仍是常量 `text/xml`。

所以"看到 N 个附件/引用就有 N 份格式声明""MIME 随附件数量变化"都是错误推断；
默认 `text/xml` 甚至与实际负载无关。

### 3.2 正确的辨认算法

对一份已验证的签名，按下列步骤把格式声明与数据对象对应起来：

1. 只取**被签名保护**的 `DataObjectFormat`：
   `XAdESVerifyResult.signed_xml` 是验证器返回的已认证 `SignedProperties`
   往返解析结果（`signxml/verifier.py` 第 753 行注释明确说明只返回已签名数据，
   避免触及未签名内容）。不要从 `signature_xml` 或原始输入文档里读取 `DataObjectFormat`。
   注意当前 `signed_properties` 字段的 docstring（xades.py 第 93–94 行）称其为
   `SignedProperties`，但实现实际返回的是 `SignedSignatureProperties`
   （xades.py 第 419–426 行）；`SignedDataObjectProperties` 与它同级、位于父元素
   `SignedProperties` 下，需要用 `signed_properties.getparent()` 定位（实测：`signed_properties` 的 tag 为
   `SignedSignatureProperties`，parent 为 `SignedProperties`，其中能找到
   `SignedDataObjectProperties` 下的 `DataObjectFormat`）。
2. 对每条 `DataObjectFormat`，取 `ObjectReference` 值，要求形如 `#<id>`；
   在**已验证的 `SignedInfo`**（`signature_xml` 中的 `SignedInfo`，其签名已被验证）
   的 `Reference` 集合中按 `Reference/@Id` 做**精确匹配**。
3. 由匹配到的 `Reference` 在第 2 步 `SignedInfo` 中的**位置索引**，找到对应的
   `VerifyResult`（`XMLVerifier.verify` 按 `SignedInfo` 中 `Reference` 顺序填充
   `verify_results`，`signxml/verifier.py` 第 702–714 行）。
   该 `VerifyResult.signed_data` / `signed_xml` 才是该引用实际覆盖的（已验签）负载。
4. 若同一负载被多个 `Reference` 覆盖，必须逐条 `Reference` 处理：
   每个 `Reference` 的 `Transforms` 可能不同，其实际摘要输入也可能不同；
   某条 `Reference` 上的格式声明**不能**自动外推到指向同一 URI 的其他 `Reference`。
   不要按 URI 去重后再套用格式。
5. 拒绝以下情形（规范意义上无法成立）：
   - `ObjectReference` 为空串或绝对/外部 URI（不是同文档片段）；
   - `ObjectReference` 片段解析不到任何 `Reference/@Id`（悬空）；
   - `ObjectReference` 指向 `SignedProperties`、`KeyInfo`、`Manifest` 等非数据引用；
   - 同一 `Reference` 上出现多发且互相矛盾的 `DataObjectFormat`
     （schema 允许 0..n，但语义上对同一引用重复声明 MIME 是歧义）。

### 3.3 实现中的实测行为

| 场景 | 生成的 `ObjectReference` | 说明 |
| --- | --- | --- |
| 默认 enveloped，负载无 `Id` | `#SignXMLReference<token>`（对应 `URI=""`） | 绑定到整文档引用，可辨认 |
| `reference_uri=["#a1","#b1"]` | 仅 `#a1` 的 `Reference` | 第二条数据引用无声明 |
| 同一 URI 重复 `["#a1","#a1"]` | 第一条的 `Reference` | 第二条无 `Id` 无声明 |
| detached 默认 | `#object` 的 `Reference` | 正常 |
| detached + 仅 `signature_properties` | `#prop` 的 `Reference` | **错绑**到签名属性引用 |
| `reference_uri=[]` | —（`InvalidInput`） | 无 `Reference` 可绑 |
| 自定义 signer 写 2 条 DOF 指向同一 `Reference`，MIME 冲突 | 两条均 `#R0` | 验证通过，无冲突检测 |

---

## 4. 格式不一致时验证证据的范围

### 4.1 哪些内容有密码学证据

`DataObjectFormat` 位于 `SignedProperties` 内（xades.py 第 175–194 行）。
它的认证链条是：

```
SignedProperties  →  Reference(Type=SignedProperties) 的 DigestValue
                  →  SignXML 对 SignedInfo 的 SignatureValue
```

因此：

- **被签名后修改** `DataObjectFormat` 的 `MimeType`、`Description` 或
  `ObjectReference` → `SignedProperties` 摘要不匹配 → 验签失败
  （实测 `InvalidDigest: Digest mismatch for reference 2 (...SignedProperties...)`）。
- `Reference/@Id` 是在 annotator 阶段、c14n 与签名之前补上的（第 1 节），
  所以这对绑定关系的改动同样会被摘要检出。
- 从 `SignedInfo` 中删除被声明覆盖的 `Reference` → `SignedInfo` 签名失败
  （测试向量 `nonconformant-dss-signed-altered-refRemoved.xml` 走
  `InvalidSignature`）。此时"引用摘要 + 格式声明"两层证据同时消失。

### 4.2 哪些内容没有证据（SignXML 不检查）

验证侧 `XAdESVerifier._verify_signed_properties`（xades.py 第 419–426 行）只做三件事：
`_verify_signing_time`（当前为空实现）、`_verify_cert_digests`、可选的
`_verify_signature_policy`。**没有**任何 `DataObjectFormat` 处理代码
（全仓库 grep 确认：除生成侧与 dataclass/导出外，验证侧无引用）。

实测矩阵（均使用默认 `validate_schema=True`、`expect_references=4`）：

| 签名内 `ObjectReference` 取值 | 验签结果 |
| --- | --- |
| 指向第一/第二条数据 `Reference` 的 `Id` | 通过 |
| 指向数据节点的 `Id`（如 `#a1`，而非 `Reference` 的 `Id`） | 通过（语义上错绑） |
| 悬空片段 `#no-such-id` | 通过 |
| 空串 `""` | 通过 |
| 绝对外部 URI `http://example.org/x` | 通过 |
| 指向 `SignedProperties` 那条 `Reference` 的 `Id` | 通过 |
| 同一 `Reference` 上两条冲突的 `DataObjectFormat` | 通过 |
| 负载为 XML 却声明 `MimeType="application/pdf"` | 通过 |

也就是说：**格式声明与对象/实际类型的一致性，不在 SignXML 提供的验证证据内**。
签名只证明"某人在某时签署了这条格式声明"，不证明"这条声明描述了某个真实存在的对象"。
需要该断言的一方必须自行执行第 3.2 节的解析，并把 `MimeType` 与
`VerifyResult.signed_data` 的实际形态（能否解析为 XML、声明编码等）比对。

### 4.3 Schema 校验不能作为证据边界

`validate_schema`（`signxml/verifier.py` 第 426、570–571 行；`validate_schema`
第 769–776 行按 `XAdESProcessor.schema_files` 依次尝试 `XAdESv141.xsd`、
`XAdES01903v141-201601.xsd`、`XAdES01903v141-201506.xsd`，它们各自 import
XAdES 1.4.1 / 01903 v1.3.2 的 XSD）只约束元素/属性结构：

- 缺 `ObjectReference` 属性 → `DocumentInvalid`；
- 悬空但格式合法的 `ObjectReference` → 仍 schema-valid（`xsd:anyURI`）；
- 在 `ds:Object` 下注入一个未签名的 `DataObjectFormat`：
  `ObjectType` 是 `mixed` 且带 `any namespace="##any"` 通配
  （`xmldsig-core-schema.xsd` 第 246–253 行），因此 **schema 校验也会放过**；
- 同一注入若放在 `QualifyingProperties` 直接子级，schema 会拒绝
  （该处没有通配），但把默认的 `validate_schema` 关掉即可绕过
  （测试里非一致性向量本就常以 `validate_schema=False` 验证）。

实测未签名注入：

| 注入位置 | schema 开 | schema 关 | 影响 |
| --- | --- | --- | --- |
| `ds:Object` 子元素 | 通过 | 通过 | 只出现在 `signature_xml`，不在 `signed_xml` |
| `QualifyingProperties` 子元素 | 拒绝 | 通过 | — |

结论：`signature_xml` 里出现的 `DataObjectFormat` 不因"schema 通过"就成为可信证据；
可信证据的判据只有"位于 `signed_xml`（已签名的 `SignedProperties` 往返结果）内"。

### 4.4 证据范围的其他实现边界

- `XAdESVerifier.verify` 只对**第一条** tag 为 `SignedProperties` 的 `VerifyResult`
  构造 `XAdESVerifyResult` 并 `break`（xades.py 第 458–469 行）。
  多重签名 / 反向签名（counter signature）中的其他 `SignedProperties` 及其
  `DataObjectFormat` 不会被转换为 `XAdESVerifyResult`。
  仅当主签名的 `SignedProperties` 引用存在时，相关证据才可见。
- `expect_references`（`XAdESSignatureConfiguration` 默认 3，xades.py 第 62–67 行；
  计数逻辑在 `signxml/verifier.py` 第 712–714 行）统计的是**全部**引用，
  含 `SignedProperties` 与 `KeyInfo`。多数据引用会改变总数
  （1 个数据引用 = 3；2 个 = 4），与 `DataObjectFormat` 数量无关。
  用引用总数反推"有几个附件/几份格式声明"同样不成立。
- 验证器返回的 `signed_xml` 是 c14n 往返后的副本（`signxml/verifier.py`
  第 753–763 行"只返回已签名数据"）。若调用方改从原始输入文档读取
  `DataObjectFormat`，就等于绕过上述边界，重新引入未签名/歧义副本。
- `xades.py` 第 473 行的 `TODO: assert all mandatory signed properties are set`
  表明对 XAdES 必备属性的断言尚未实现，`DataObjectFormat` 的规范性检查
  自然也不在其中。
- Manifest 中的 `Reference` 不是 SignXML 认可的绑定目标：`SignedInfo` 里的
  `Reference(Type=...#Manifest)` 会被 `_reject_manifests` 直接拒绝
  （`signxml/verifier.py` 第 333–335 行），Manifest 内部 `Reference` 的摘要
  也不会被校验。因此像 `Signature-X-CZ_SEF-4.xml` 那样把 `DataObjectFormat`
  指向 Manifest 内 `Reference/@Id` 的写法，在 SignXML 中既无法验签、也无证据可依。

---

## 5. 消费方检查清单（建议）

1. 只从 `XAdESVerifyResult.signed_xml` 的 `SignedProperties/SignedDataObjectProperties`
   读取 `DataObjectFormat`；忽略 `signature_xml` 和原始输入中的同名元素。
2. `ObjectReference` 必须是非空片段 URI，且能精确匹配已验证 `SignedInfo` 中某个
   `ds:Reference` 的 `Id`；拒绝指向 `SignedProperties`/`KeyInfo`/`Manifest` 的引用。
3. 通过 `Reference` 在 `SignedInfo` 中的索引定位对应 `VerifyResult`，
   再用其 `signed_data`/`signed_xml` 与实际声明核对（如 MIME 与 XML 可解析性、编码）。
4. 不做"按附件数量/引用数量/URI 去重"的推断；同一负载多引用时逐条核对。
5. 需要强约束时，在应用层拒绝：悬空/外部/空 `ObjectReference`、重复冲突声明、
   以及 `MimeType` 与负载形态不符的声明（SignXML 本身不会拒绝）。

---

## 6. 实现缺口小结

| 缺口 | 位置 | 影响 |
| --- | --- | --- |
| 只绑定第一条 `Reference`，未按 `Type`/`URI` 过滤 | `xades.py:301-315` | 无数据引用（如 detached + `signature_properties`）时错绑 |
| 一个全局 `XAdESDataObjectFormat` 无法按引用分别声明 | `xades.py:126,146-148` | 多数据引用只声明第一条 |
| 每个签名的默认 DOF 恒为 `text/xml` + 通用 Description | `xades.py:81-84,146-148` | 声明可能与负载无关，鼓励"猜格式" |
| 验证侧不解释 `DataObjectFormat` | `xades.py:419-426` | 悬空/外部/错位目标、冲突声明、MIME 不符均通过 |
| Schema 仅校验属性存在 | `XAdES01903v132-201506.xsd:320-330` | 无法提供语义证据 |
| 只转换第一个 `SignedProperties` 结果 | `xades.py:458-469` | 反向签名等场景的格式声明不可见 |

---

## 7. 复现方法

以下实验均在项目根目录用系统 `python3`、`PYTHONPATH=.` 直接运行（依赖
`lxml` 6.2.1、`cryptography` 50.0.2），证书/密钥取自 `test/example.pem`、
`test/example.key`；验签时因示例证书已过期，需传
`SignatureConfiguration(verification_time=datetime(2020,1,1,tzinfo=timezone.utc))`。
关键复现点：

- 用 `XAdESSigner(reference_uri=["#a1","#b1"])` 观察只生成一条 DOF；
- 用自定义 signer 覆盖 `add_data_object_format` 写入任意 `ObjectReference`，
  再 `XAdESVerifier.verify`，可复现 4.2 的通过矩阵；
- 把 `DataObjectFormat` 注入 `ds:Object` 子元素后对比
  `signature_xml` 与 `signed_xml` 中的 DOF 数量差异；
- 修改已签名 DOF 的 `MimeType`/`ObjectReference` 观察 `InvalidDigest`。

## 8. 参考

- ETSI EN 319 132-1（XAdES 基础签名）
  <https://www.etsi.org/deliver/etsi_EN/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf>
- W3C XAdES（`DataObjectFormat` 定义的历史版本）
  <https://www.w3.org/TR/XAdES/>
- 本仓库 schema：`signxml/xades/schemas/XAdES01903v132-201506.xsd`、
  `signxml/xades/schemas/XAdES.xsd`、`signxml/schemas/xmldsig-core-schema.xsd`
- 互操作向量：`test/xades/`。`xades-fake-counter-signature.xml` 的主签名 `SignedInfo`
  有 3 条引用（2 条数据引用各带一条 DOF，指向 `Reference/@Id`：
  `#r-sample.xml`、`#r-sampleISO.xml`）；文件中的第 4、5 条引用属于内层签名。
  `Signature-X-CZ_SEF-4.xml` 有 4 条 `SignedInfo` 引用，10 条 DOF 全部指向
  `Manifest` 内的 `Reference/@Id`——这种形态无法在 SignXML 中验证（Manifest 被拒绝）。
  同一附件被多次引用时的实际输出形态，由上文 `reference_uri=["#a1","#a1"]` 的实测给出。
