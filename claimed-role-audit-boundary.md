# ClaimedRole 审计边界报告：声明、签章与权威授予的证据分层

| 项目 | 内容 |
|---|---|
| 分析对象 | SignXML（Python XML Signature / XAdES 库），工作区 `/srv/fb2/mei8085/0847-signxml-2-36bc240c` |
| 代码版本 | v5.4.0（提交 `2786396`，分支 `task/847`，工作区初始干净） |
| 分析日期 | 2026-12-06 |
| 分析方式 | 通读 `signxml/xades/xades.py`、`signxml/verifier.py`、`signxml/signer.py`、`signxml/processor.py`、`signxml/util/__init__.py` 及随库 XSD/测试/夹具；并在隔离虚拟环境中运行行为探针与仓库自带测试验证 |
| 复现产物 | `audit-scratch/probe_roles.py`（场景 A–K）、`audit-scratch/probe_boundary.py`（场景 L–O）、转录 `audit-scratch/probe-transcript.txt`、`audit-scratch/probe-boundary-transcript.txt` |
| 结论性质 | 本报告只描述**该实现实际支持的保证**；不构成对任何具体签署者岗位真实性的法律或人事认定 |

---

## 1. 结论速览

XAdES 中的 `ClaimedRole` 是**签署者写入签名保护范围内的自报岗位字符串**。审计时必须把三类证据分开：

| 证据层级 | 审计问题 | SignXML v5.4.0 是否产出该证据 | 实现载体 | 关键边界 |
|---|---|---|---|---|
| **E1 声明存在** | 文档里有没有、有哪些 `ClaimedRole` 文本？ | ✅ 能观察、能经公开 API 取回 | `xades:SignerRole/xades:ClaimedRoles/xades:ClaimedRole` 节点；`XAdESVerifyResult.signed_properties` | 任何人都能构造任意声明；存在性与真假无关 |
| **E2 签章有效 + 完整性** | 这些声明是否就是被验证签名覆盖的那份、事后有无改动、签名密钥/证书是否满足接收方信任策略？ | ✅ 能支持（在调用方正确配置信任锚的前提下） | SignedProperties 的 Reference 摘要 + SignedInfo 签名 + X.509 信任校验 + SigningCertificate(V2) 摘要绑定 + XSD 结构校验 | 库**不读取、不校验角色内容**；信任锚由调用方配置；只保证被覆盖节点的完整性，不保证其他位置的同名节点 |
| **E3 岗位已获权威授予** | 签署者是否被权威机构（人事系统/属性权威）真正授予该岗位？ | ❌ **不能支持** | 标准留有 `CertifiedRoles/CertifiedRole`、`SignerRoleV2/CertifiedRolesV2`（X.509 属性证书）、`SignedAssertions` 载体，但本库**既不写入也不验证**它们 | 必须在 SignXML 之外接入权威授予记录或属性证书验证栈，并做身份与角色比对 |

**一句话结论**：使用 `XAdESVerifier` 成功验证并从返回的 `XAdESVerifyResult.signed_properties` 提取角色，可以形成"**某个被接收方信任的签名密钥，在签名时把这 N 条逐字角色声明放入了 XAdES SignedProperties，且这些内容事后未被篡改**"的审计证据；但该实现**不能**据此得出"签署者确实拥有这些岗位"的结论——权威授予证据在本实现的能力边界之外。

仓库自带测试 `test/test.py::TestXAdES` 在本分析环境中 **4 passed**（含全部 XAdES 互操作夹具子流程）；两个含 `ClaimedRole` 的真实夹具 `Signature-X-UK_ASC-2.xml`（角色 `Manager`）与 `factura_ejemplo2_32v1.xml`（前缀 `etsi:`，角色 `emisor`）均验证通过并可提取角色。

---

## 2. 标准中的角色模型，以及本库覆盖了哪一段

随库附带的 XAdES schema 明确定义了两类性质完全不同的角色信息：

```xsd
<!-- signxml/xades/schemas/XAdES.xsd:334-351（v1.3.2 命名空间） -->
<xsd:element name="SignerRole" type="SignerRoleType"/>
<xsd:complexType name="SignerRoleType">
  <xsd:sequence>
    <xsd:element name="ClaimedRoles"   type="ClaimedRolesListType"   minOccurs="0"/>
    <xsd:element name="CertifiedRoles" type="CertifiedRolesListType" minOccurs="0"/>
  </xsd:sequence>
</xsd:complexType>
<xsd:complexType name="ClaimedRolesListType">
  <xsd:sequence>
    <xsd:element name="ClaimedRole" type="AnyType" maxOccurs="unbounded"/>   <!-- 自报，自由内容 -->
  </xsd:sequence>
</xsd:complexType>
<xsd:complexType name="CertifiedRolesListType">
  <xsd:sequence>
    <xsd:element name="CertifiedRole" type="EncapsulatedPKIDataType" maxOccurs="unbounded"/> <!-- 权威认证的 PKI 凭证 -->
  </xsd:sequence>
</xsd:complexType>
```

`XAdES01903v132-201601.xsd:386-417` 还定义了 V2 模型：`SignerRoleV2` 可含 `ClaimedRoles`、`CertifiedRolesV2`（每个 `CertifiedRole` 是 `X509AttributeCertificate` 或 `OtherAttributeCertificate`）以及 `SignedAssertions`。

三者的审计语义截然不同：

- **ClaimedRole（声明角色）**：签署者自己填写的字符串，schema 类型是 `AnyType`——没有枚举、没有词表、没有颁发者、没有密码学凭证。标准本身就把它定位为"声明"而非"证明"。
- **CertifiedRole / CertifiedRoleV2（认证角色）**：由属性权威（Attribute Authority）签发、以 PKI 数据（典型为 X.509 属性证书）封装的角色凭证，其真实性需要验证签发者、链、有效期、吊销状态。
- **SignedAssertion（签名断言）**：可携带第三方签名的角色断言。

对整个 `signxml/` 包的 Python 代码检索结果：**不存在任何 `CertifiedRole`、`AttributeCertificate`、`SignedAssertion`、OCSP、CRL、吊销或时间戳验证的实现**；唯一相关的是 `signxml/xades/xades.py:325-326` 的 TODO：

```python
# TODO: document/support SignatureTimeStamp / timestamp attestation
# SignatureTimeStamp is required by certain profiles but is an unsigned property
```

即：本库只实现了角色模型中**自报声明**这一段的写入与（通过签名覆盖的）完整性保护；权威授予那一段只有 schema 声明，没有任何代码路径。

---

## 3. 多个 ClaimedRole 的保存：写入侧完整跟踪

### 3.1 入口：一个 Python 字符串列表

`XAdESSigner` 构造函数接受 `claimed_roles: list | None = None`（`signxml/xades/xades.py:122-145`）：

```python
def __init__(
    self,
    signature_policy: XAdESSignaturePolicy | None = None,
    claimed_roles: list | None = None,          # xades.py:125
    data_object_format: XAdESDataObjectFormat | None = None,
    **xml_signer_args,
) -> None:
    ...
    self.signed_signature_properties_annotators = [
        self.add_signing_time,
        self.add_signing_certificate,
        self.add_signature_policy_identifier,
        self.add_signature_production_place,
        self.add_signer_role,                   # xades.py:139
    ]
    ...
    self.claimed_roles = claimed_roles          # xades.py:145
    ...
    self.namespaces.update(xades=namespaces.xades)   # v1.3.2 命名空间
```

文档契约（`xades.py:110-112` 与 `README.rst:305-313`）是"a list of strings to use as text for the **ClaimedRole** tags"。注意类型标注只是提示，**没有任何运行时校验**。

### 3.2 序列化：每个列表项 → 一个同级 `ClaimedRole` 节点

实际写入逻辑只有 9 行（`signxml/xades/xades.py:291-299`）：

```python
def add_signer_role(self, signed_signature_properties, sig_root, signing_settings: SigningSettings):
    # SignerRole or SignerRoleV2
    if not self.claimed_roles:
        return
    signer_role = SubElement(signed_signature_properties, xades_tag("SignerRole"), nsmap=self.namespaces)
    claimed_roles = SubElement(signer_role, xades_tag("ClaimedRoles"), nsmap=self.namespaces)
    for claimed_role in self.claimed_roles:
        claimed_role_node = SubElement(claimed_roles, xades_tag("ClaimedRole"), nsmap=self.namespaces)
        claimed_role_node.text = claimed_role
```

保存形态因此具有以下确定性质（均经探针 A 实测）：

1. **路径固定**：`ds:Signature/ds:Object/xades:QualifyingProperties/xades:SignedProperties/xades:SignedSignatureProperties/xades:SignerRole/xades:ClaimedRoles/xades:ClaimedRole`，命名空间为 `http://uri.etsi.org/01903/v1.3.2#`（`signxml/util/__init__.py:45`，`xades_tag` 见 `:62-63`）。
2. **一对一共存、文档顺序**：列表第 i 项成为第 i 个 `ClaimedRole`，不排序、不去重、不合并。探针用 5 项 `["Chief Audit Officer", "财务负责人", "auditor@example.org", "Chief Audit Officer", ""]` 签名，序列化得到 5 个节点，重复项与中文均原样保留。
3. **纯文本、无属性、无类型标识**：库生成的 `ClaimedRole` 没有 `Type`/`Qualifier` 等属性，文本直接作为元素文本（XML 转义由 lxml 完成）。
4. **空字符串产生空元素**：`""` → `<xades:ClaimedRole></xades:ClaimedRole>`；该节点经验证端规范化往返后，lxml 的 `.text` 读取为 `None`（探针 B 中第 5 个角色取回 `None` 而非 `""`）。审计提取代码应按 `node.text or ""` 或显式区分 `None` 处理。
5. **`None` 或空列表 → 整个 `SignerRole` 不出现**：`if not self.claimed_roles: return`（`xades.py:293-294`）。探针 H 确认 `claimed_roles=None` 与 `claimed_roles=[]` 两种情况下文档中均无 `SignerRole`，验证正常、提取结果为 `[]`。即"未声明角色"与"声明了空角色列表"在产出 XML 上不可区分。
6. **输入契约靠调用方自律**（探针 I 实测）：
   - 列表项为整数 `[12345]`：签名阶段 lxml 抛 `TypeError: Argument must be bytes or unicode, got 'int'`；
   - 列表项为 `None`：生成一个空 `<xades:ClaimedRole/>` 并正常签名；
   - 误传裸字符串 `"ROLE-A,ROLE-B"`：`for ... in self.claimed_roles` 按字符迭代，生成 **13 个**单字符 `ClaimedRole`（`R`,`O`,`L`,`E`,`-`,`A`,`,`…）。库不会把字符串当作单个角色。
7. **角色保存在签名者实例状态上，可跨文档复用**：同一 `XAdESSigner` 实例对两份不同文档 `sign()`，每次都会重新执行 annotator 并写入相同角色（探针 J）；`sign()` 调用没有 per-call 的 `claimed_roles` 覆盖参数。审计上若一个签名服务用同一个 signer 实例批量签发，所有签名携带同一组角色——这是实现的实际行为，不是逐文档协商。

### 3.3 多角色内容如何被纳入签名保护

`XAdESSigner._build_xades_ds_object`（`xades.py:163-194`）在签名树中创建 `Object → QualifyingProperties(Target=#SignatureId) → SignedProperties(Id=…) → SignedSignatureProperties`，依次执行全部 SSP annotator（`add_signer_role` 是其中之一），随后：

```python
# xades.py:191-194
self._add_reference_to_signed_info(
    sig_root, signed_properties, Type="http://uri.etsi.org/01903#SignedProperties"
)
self._add_reference_to_signed_info(sig_root, key_info)
```

`_add_reference_to_signed_info`（`xades.py:196-206`）为被引用节点在 `SignedInfo` 中追加一个 `Reference`（**无 Transforms**），写入 `DigestMethod`（默认 SHA-256）和 `DigestValue = base64(SHA-256(canonicalize(SignedProperties)))`，规范化算法取签名器的 `c14n_alg`，默认 `CanonicalizationMethod.CANONICAL_XML_1_1`（`signxml/signer.py:109`）。

`SignedInfo` 中三个 Reference 的建立顺序（`signxml/signer.py:509-531` 先建业务文档引用，XAdES annotator 后追加两个引用）为：

| Reference 序号（验证报错中的 index） | 指向 | 探针 B 中返回的 signed root 本地名 |
|---|---|---|
| 0 | 业务文档（enveloped，带 enveloped + c14n 变换） | `report` |
| 1 | `SignedProperties`（含全部 ClaimedRole），Type=…#SignedProperties | `SignedProperties` |
| 2 | `KeyInfo`（含 X.509 证书） | `KeyInfo` |

最后整个 `SignedInfo` 的规范化字节被 `SignatureValue` 签名（`signxml/signer.py:297-342`）。因此，**每一个 `ClaimedRole` 的文本、节点存在性、兄弟顺序都包含在 Reference 1 的摘要输入里**，而 Reference 1 的摘要值又被 SignedInfo 签名覆盖——这是 E2 证据的密码学链条起点。

仓库自带测试只覆盖单角色 `["signer"]`（`test/test.py:1994`，用于 `test_xades_roundtrip` 与 `test_xades_roundtrip_with_cert_chain`），且断言只检查返回类型与 `signed_properties` 属性存在（`test.py:2020-2021, 2050-2051`），**没有任何对角色内容、多角色顺序或篡改的断言**。本报告的探针补齐了这一行为面。

---

## 4. 接收方验证路径：库实际校验了什么、留给调用方什么

### 4.1 `XAdESVerifier.verify` 的流水线

入口（`signxml/xades/xades.py:428-474`）是对基类 `XMLVerifier.verify`（`signxml/verifier.py:417-720`）的包装：

1. **强制 X.509**：`if expect_config.require_x509 is not True: raise InvalidInput("XAdES signatures require X509")`（`xades.py:453-454`）。
2. **基类通用 XMLDSig 验证**（`verifier.py`）：
   - 解析输入、拒绝 `Manifest`（`verifier.py:563-564`；Manifest 一律不支持）；按 `config.location`（默认 `.//`）定位**第一个** `ds:Signature`（`verifier.py:149-153, 565`），复制签名子树（`:568`）。
   - **Schema 校验签名子树**（`verifier.py:570-571`）：`XAdESProcessor.schema_files = ["XAdESv141.xsd", "XAdES01903v141-201601.xsd", "XAdES01903v141-201506.xsd"]`（`xades.py:98`），逐个尝试直到一个通过（`verifier.py:769-779`）。`XAdESv141.xsd` 导入 `XAdES.xsd`（v1.3.2 角色定义所在），后者再导入 xmldsig schema。默认 `validate_schema=True`。
   - 算法白名单：签名方法/摘要算法必须在 `SignatureConfiguration` 允许集合内（默认排除所有 SHA1，`verifier.py:71-83, 409-415, 580`）。
   - **证书与信任**（`verifier.py:603-674`）：
     - 传入 `x509_cert=` 时直接使用该钉扎证书（`:643-648`），**不构建证书链**，只做有效期检查（`:650`）与可选 `cert_subject_name` 的 CN 匹配（`:652-656`）；
     - 未传时从 `ds:KeyInfo/ds:X509Data/ds:X509Certificate` 取证书链，用 `X509CertChainVerifier` 验证：默认信任库是 `certifi.where()`（`signxml/util/__init__.py:234-236`），终端实体策略要求存在 `KeyUsage` 且含 `digitalSignature`（`:257-262`），CA 策略为 webpki 默认（`:264-265`），并按 `verification_time`（默认当前时间）检查有效期；链顺序失败会反转重试一次（`:294-301`）；
     - `ca_pem_file=` 可指定内部 CA 束。
   - **签名密码学验证**：用签名证书公钥校验 `SignatureValue` 对规范化 SignedInfo 的签名（`verifier.py:658-667` 与 `_verify_signature_with_pubkey` `:155-232`）；若 KeyInfo 同时含 `KeyValue`，还比对其与证书公钥一致（`:669-674, 382-407`）。
   - **逐 Reference 摘要校验**（`verifier.py:702-710` 与 `_verify_reference` `:722-767`）：解析 URI（同文档 `#Id` 定位，`:164-188`）、应用 Transforms、规范化、重算摘要并比对；不匹配抛 `InvalidDigest("Digest mismatch for reference {index} ...")`（`:750-751`）。返回的 `VerifyResult.signed_xml` 是**摘要校验通过后、规范化字节重新解析出的节点**（`:753-761, 767`），注释等不可信内容已被规范化处理。
   - 引用数量断言：`expect_references` 为整数时必须恰好相等（`verifier.py:712-714`）；XAdES 默认配置为 3（`xades.py:62`）。
3. **回到 XAdES 层**（`xades.py:455-474`）：结果必须是 list；在各 `VerifyResult` 中找 `signed_xml.tag == {…v1.3.2#}SignedProperties` 的那一个，调用 `_verify_signed_properties`（`:419-426`），并把结果替换为 `XAdESVerifyResult`：

```python
@dataclass(frozen=True)
class XAdESVerifyResult(VerifyResult):
    signed_properties: _Element
    "The XAdES SignedProperties element that was verified as signed by the signature"
```

   注意 `signed_properties` 实际是其中的 **`xades:SignedSignatureProperties`** 元素（`xades.py:426` 用 `self._find(verify_result.signed_xml, "xades:SignedSignatureProperties")` 取得）。随后 `break`；找不到 `SignedProperties` 抛 `InvalidInput`（`:470-471`）。最终返回包含全部 Reference 结果的列表（`:474`）。

`_verify_signed_properties` 执行的 XAdES 专属检查只有三项（`xades.py:419-426`）：

- `_verify_signing_time`：**空实现 `pass`**（`:327-328`）——不校验 SigningTime；
- `_verify_cert_digests`（`:375-394`）：要求 `SignedSignatureProperties` 中恰好存在一个 `SigningCertificate` 或 `SigningCertificateV2`（否则 `InvalidInput`，`:387-390`）；校验每个 `xades:Cert/xades:CertDigest` 与 KeyInfo 内嵌证书的指纹一致（`_verify_cert_digest` `:349-373`）；当调用方钉扎了 `x509_cert` 时，第一个 Cert 摘要还必须等于钉扎证书指纹（`:368-373`）。这把 XAdES 签名属性与实际签名证书绑定，防止 KeyInfo/证书替换混淆；
- 可选的 `expect_signature_policy`：比对 `SignaturePolicyId/Identifier` 文本与策略哈希（`:396-417`）。

**关键事实：上述整条验证链中没有任何代码定位、解析、比对或断言 `SignerRole`/`ClaimedRole`。** 角色的"被验证"完全是间接的——它们所在的 `SignedProperties` 整体通过了 Reference 1 摘要与签名校验；角色本身的读取与语义判断被留给调用方（README 也只示范 `verify_result.signed_properties  # use this to access parsed XAdES properties`，`README.rst:322-325`）。

### 4.2 接收方提取多个角色的正确方式

应从**验证返回的** `XAdESVerifyResult.signed_properties` 提取，而不是对原始输入文档做全树 XPath：

```python
from signxml.util import namespaces
from signxml.xades import XAdESVerifier, XAdESVerifyResult, XAdESSignatureConfiguration

results = XAdESVerifier().verify(
    doc,
    x509_cert=trusted_cert,          # 或 ca_pem_file="internal-ca.pem" / cert_subject_name="..."
    expect_config=XAdESSignatureConfiguration(expect_references=3),
)

roles: list[str | None] = []
for result in results:
    if isinstance(result, XAdESVerifyResult):
        roles = [
            node.text
            for node in result.signed_properties.findall(
                ".//xades:SignerRole/xades:ClaimedRoles/xades:ClaimedRole",
                namespaces=namespaces,   # xades -> http://uri.etsi.org/01903/v1.3.2#
            )
        ]
```

实测确认（探针 B）：上述路径对 5 个角色（含中文、重复值、空串）全部按文档顺序取回；`result.signed_properties.tag` 为 `{http://uri.etsi.org/01903/v1.3.2#}SignedSignatureProperties`。对使用 `etsi:` 前缀的西班牙发票夹具，因为前缀只影响序列化、XPath 按命名空间匹配，同一提取代码得到 `['emisor']`；UK 夹具得到 `['Manager']`（探针 K，两者均先验证成功）。

提取时的注意点：

- 空 `ClaimedRole` 的 `.text` 为 `None`（lxml 对空元素的语义），审计落库前需归一化；
- 该树来自规范化后的摘要载荷，已经过"See what is signed"处理（`verifier.py:753-755` 注释明确只返回被签名的 XML），不包含未被摘要覆盖的注释/文本碎片；
- 若文档使用 `SignerRoleV2`，其 `ClaimedRoles` 引用的是同一 `ClaimedRolesListType`/`ClaimedRole` 定义（`XAdES01903v132-201601.xsd:395`），同一 XPath 同样适用；
- 一次 `verify()` 调用只验证 `config.location` 选中的**一个** Signature（默认文档顺序第一个）。含多个签名/计数器签名的文档（如夹具 `xades-fake-counter-signature.xml` 含 2 个 `ds:Signature`）需要按位置分别配置 `location` 多次验证，并把每个 `XAdESVerifyResult` 的角色分别归档。

---

## 5. 三种证据的严格区分（审计核心）

### 5.1 E1 — 声明存在（Claim presence）

**可表述的命题**："该 XML 文档的 `xades:SignerRole/xades:ClaimedRoles` 下存在 N 个 `ClaimedRole` 元素，其（规范化后）文本依次为 `[r1, …, rN]`。"

**实现如何产生该证据**：写入侧由 `add_signer_role` 生成；读取侧由调用方对 `XAdESVerifyResult.signed_properties`（或未验证的原始树）做 XPath 得到。这是纯粹的 XML 结构观察。

**成立条件**：仅需文档可解析。即使完全不运行验证，任何人都能在 XML 里写出任意 `ClaimedRole`——探针 G 中签署者传入 `["Chief Executive Officer", "Security Director"]`，这些头衔与 `["signer"]` 一样是普通字符串。

**能支持的审计结论**：文档携带了哪些**自报**岗位标签、数量、逐字内容与顺序；没有携带该元素时，可记录"本签名未包含 ClaimedRole 声明"（注意 `None`/`[]`/缺元素三种情况在产出上同形）。

**不能支持的结论**：角色文本为真；填写者与证书主体是同一自然人；该岗位在组织中存在或被授予。

### 5.2 E2 — 签章有效与完整性（Signature validity & integrity）

**可表述的命题**（在调用方信任配置正确、`verify()` 未抛异常时）："接收方从 `XAdESVerifyResult` 取得的角色列表，就是签名时刻由持有验证私钥的一方放入 `SignedProperties` 的那份列表；`SignedProperties` 的摘要、SignedInfo 的签名、签名证书的信任状态、XAdES 证书摘要绑定与结构校验均通过；文档自签名后，被覆盖节点（含全部 ClaimedRole）未发生任何改动。"

**机制链**：Reference 1 摘要（`xades.py:191-206`）→ SignedInfo 签名（`signer.py:297-342`）→ 验证端公钥密码学校验（`verifier.py:658-667`）→ 逐引用摘要比对（`verifier.py:750-751`）→ X.509 信任/有效期/KeyUsage（`verifier.py:603-656`，`util/__init__.py:217-301`）→ SigningCertificate(V2) 摘要绑定（`xades.py:375-394`）→ XSD 结构校验（`verifier.py:570-571`）。

**信任模式实测（探针 L，同一签名、内嵌叶证书+临时 CA 链）**：

| 接收方配置 | 结果 | 含义 |
|---|---|---|
| `XAdESVerifier().verify(doc)` 无证书参数 | ❌ `InvalidCertificate`（默认 certifi 库中没有该私有 CA；链/策略失败） | 默认配置只信任公共 CA 体系 |
| `ca_pem_file="audit-scratch/audit-ca.pem"`（显式信任临时 CA） | ✅ ACCEPTED，角色 `['Auditor']` | 完整链验证到调用方指定信任锚 |
| `x509_cert=leaf_cert`（钉扎签署证书） | ✅ ACCEPTED，角色 `['Auditor']` | 跳过链构建，信任由带外预置的证书决定，仍检查有效期 |

这正对应库文档的"Establish trust"告诫（`verifier.py:476-485`）：不传信任参数时，"任何人都可以拿到一张 SSL 证书并生成一个你会信任的签名"。**E2 的"有效"永远是相对于接收方配置的信任锚而言**；本库把信任决策留给调用方，不内置"签署者=某员工"的任何概念。

**篡改矩阵实测（对同一份含 5 角色的已签文档做事后改动后重新验证）**：

| 事后改动 | 验证结果 | 失败点 |
|---|---|---|
| 修改一个 `ClaimedRole` 文本（`财务负责人` → 伪造文本） | ❌ `InvalidDigest: Digest mismatch for reference 1 (#…-SignedProperties…)` | SignedProperties 摘要 |
| 新增一个 `ClaimedRole` 节点 | ❌ 同上，reference 1 | 同上 |
| 删除一个 `ClaimedRole` 节点 | ❌ 同上，reference 1 | 同上 |
| 交换两个 `ClaimedRole` 的兄弟顺序（Role-A/B/C → B/C/A） | ❌ 同上，reference 1 | 规范化保留文档顺序 |
| 修改业务载荷中的金额节点 | ❌ `InvalidDigest: Digest mismatch for reference 0 ()` | 业务文档引用 |
| 在 `ds:Object` 内、`SignedProperties` **之外**注入一个游离 `SignerRole`（含 `UNATTESTED-ROLE`） | ✅ **验证仍通过**；verified result 只有原来的 2 个角色；全树 XPath 却能看到 3 个角色 | 覆盖边界（见下） |
| 用任意夸张头衔正常签名 | ✅ 验证通过，角色原样取回（探针 G） | 内容语义不被评判 |
| `ClaimedRole` 内嵌任意命名空间子元素（`roleCode` 等） | ✅ 默认 schema 校验通过（schema 中 `AnyType` 子通配为 `processContents="lax"`），`itertext()` 可取回全部文本（探针 M1） | 结构自由 |
| `ClaimedRole` 上添加未声明属性 `level="3"` | ❌ `lxml.etree.DocumentInvalid`（strict wildcard：`No matching global attribute declaration … demanded by the strict wildcard`，探针 M2） | 仅形状层面的 wildcard 约束 |

**E2 能支持的审计结论**（在验证成功且信任配置正确时）：

1. 归档的角色列表与签名时刻的列表逐字、逐序一致；任何对角色文本/节点/顺序的篡改都会使验证失败（上述矩阵）；
2. 角色块与被验证的签名证书之间存在密码学绑定（经 SignedProperties 摘要 + 签名 + SigningCertificateV2 摘要三重关联）；
3. 若接收方使用钉扎证书/内部 CA/主题名约束，可把该绑定落到一个明确的证书主体上。

**E2 不能支持的结论**：

- **不能证明角色为真或已被授予**——密码学只证明"密钥持有者声明了它"，而密钥持有者与真实岗位的关系属于 E3/身份管理范畴；
- **不能自动覆盖文档中所有出现的角色文本**。探针 N 是关键边界实证：未被任何 Reference 覆盖的游离 `SignerRole` 不会导致验证失败；审计人员若对**原始文档**做 `//ClaimedRole` 全树扫描并采信，就会把不受签名保护的节点当作证据。正确做法是只采信 `XAdESVerifyResult.signed_properties` 中的节点；
- **不能自动甄别多签名文档中每组角色属于哪个签名**：单次 `verify()` 只处理 `location` 选中的第一个 Signature；计数器签名、并行签名中的角色需要逐个签名验证后分别归档；
- **不证明签名时间可靠**：`SigningTime` 校验是空实现，库也没有时间戳（RFC 3161）验证；历史时点的证书有效性可通过 `SignatureConfiguration(verification_time=...)` 复核，但签名时间戳本身不在能力内；
- **不提供角色词表/编码/业务规则校验**：`ClaimedRole` 的 XSD 类型是 `AnyType`，库代码不读角色；带任意子元素的结构化声明也能通过（M1）。`validate_schema=False`（仓库对 `nonconformant-*` 夹具的用法，`test.py:2094-2095`）还会连结构校验一起跳过，审计不可信输入时不应关闭。

### 5.3 E3 — 岗位已获权威授予（Authoritative grant）

**可表述的命题**："签名证书所标识的主体（或其代表的自然人/法人），由具有权限的权威机构在相关时点合法授予了该岗位/角色，授予凭证真实、有效、未被吊销，且凭证中的角色标识与 `ClaimedRole` 表达的岗位一致。"

**SignXML v5.4.0 的能力状态**：

- **写入侧无 API**：`XAdESSigner` 的 XAdES 专属参数只有 `signature_policy`、`claimed_roles`、`data_object_format`（`xades.py:122-128`）；`add_signer_role` 只生成 `ClaimedRoles`（`xades.py:295-299`）。调用方即使想用库的 annotator 机制自行塞入 `CertifiedRoles`，也没有任何配套的签发/封装辅助。
- **验证侧无代码**：`XAdESVerifier._verify_signed_properties` 只检查时间（空）、证书摘要、策略；全包检索无属性证书解析、AA 链验证、OCSP/CRL、`SignedAssertion` 处理。`cryptography` 底层也不提供 X.509 属性证书的解析与验证。
- **schema 只提供容器**：随库 XSD 认识 `CertifiedRole`/`X509AttributeCertificate`/`SignedAssertion` 的形状，但 schema 校验至多确认"形状像不像"，不验证凭证密码学有效性；而且库的验证流程根本不会主动查找这些元素。
- **即便文档自带权威凭证，本库也只提供完整性、不提供授予证明**：若生产方把 `CertifiedRoles` 放进同一个 `SignedSignatureProperties`，它与 `ClaimedRoles` 一样受 Reference 1 摘要保护——E2 对这些字节同样成立（"未被篡改、出自该签名"）；但接收方用本库验证后，对"该属性证书由可信 AA 签发且角色匹配"仍然**零证据**。

**E3 在审计实务中的正确取证位置（库外）**：

1. **权威授予记录比对（最直接）**：以签名证书的身份键（Subject DN + serial + issuer，或钉扎证书指纹）关联组织人事/授权系统中的岗位授予记录，核对 `ClaimedRole` 文本/规范角色码、授予有效期、状态（在职/撤销）；
2. **属性证书路径**：若文档含 `CertifiedRole`（X.509 Attribute Certificate），使用独立的 AC 验证组件验证 AA 签名链、AA 信任锚、AC 有效期与吊销状态，并把 AC 中的角色 OID/字符串与 `ClaimedRole` 做映射比对、把 AC 绑定的持有者标识与签名证书主体比对；
3. **签名断言路径**：若使用 `SignedAssertions`，验证断言签发者签名与断言内容；
4. 把上述外部证据与 E2 的验证记录（原始文档、`verify()` 成功结果、信任锚、`verification_time`、提取的角色列表、SignXML 版本）一并归档，形成完整审计链。

**E3 能支持的结论**：无——就"岗位已获权威授予"这一命题，SignXML 不产生任何可独立成立的证据；它至多为外部授予凭证提供"该凭证字节在签名保护范围内未被篡改"的完整性底座（前提是凭证位于被验证的 SignedProperties 内）。

---

## 6. 审计口径清单：实现能支持什么、不能支持什么

### 6.1 可以写入审计工作底稿的结论（按推荐用法）

1. 归档签名文档中，经 `XAdESVerifyResult.signed_properties` 提取的 `ClaimedRole` 列表（逐字、有序、含重复与空值标记），并记录提取代码与 SignXML v5.4.0；
2. 该列表所在的 `SignedProperties` 通过 Reference 摘要校验，且 `SignedInfo` 签名通过密码学验证——文档自签名时点以来，角色文本/节点/顺序未被篡改（篡改必现 `InvalidDigest`/`InvalidSignature`，已由探针矩阵验证）；
3. 签名使用的 X.509 证书满足接收方明确配置的信任策略（钉扎证书 / 指定 CA 链 / 主体 CN 约束 / 验证时点），且 XAdES `SigningCertificate(V2)` 摘要与 KeyInfo 证书、钉扎证书一致；
4. 对真实互操作文件（如 UK ASC 的 `Manager`、西班牙发票的 `emisor`），库可在正确的验证时点配置下完成验证并提取角色，与仓库 `TestXAdES` 测试结果一致。

### 6.2 不能由本实现支持、必须另行取证或降级表述的结论

1. ❌ "签署者确实担任 `ClaimedRole` 所声明的岗位"——这是 E3，库无权威授予验证；任意头衔可被合法签名（探针 G）；
2. ❌ "角色名称符合标准词表/组织岗位目录"——schema 对 `ClaimedRole` 是 `AnyType`，库无词表校验（探针 M1 显示任意结构化内容可通过）；
3. ❌ "整份文档中出现的所有角色声明都受该签名保护"——仅被验证的 `SignedProperties` 内节点受保护；游离节点、其他 Signature/计数器签名中的角色不在本次结果内（探针 N；多签名需逐签验证）；
4. ❌ "文档中的 `CertifiedRole`/属性证书/`SignedAssertion` 真实有效、由权威机构授予且未吊销"——库无相关代码；
5. ❌ "签名时间（SigningTime）真实可信 / 签名具备 XAdES-T/LT/LTA 时间戳与长期归档效力"——SigningTime 校验为空实现，时间戳/吊销/归档均为 TODO 或不支持；
6. ❌ "签名者身份已由本库认证到自然人/员工"——库只验证证书密码学与链信任；证书与自然人/岗位的映射是调用方的信任与业务流程；
7. ⚠️ 生成侧的输入怪异行为（裸字符串被拆成字符、非字符串项抛错或产生空节点、空串读回为 `None`、同一 signer 实例复用角色）若出现在被审计系统的实现中，本身应作为数据质量/控制缺陷记录。

---

## 7. 给审计接收方系统的落地建议

1. **只从验证结果树取角色**：以 `isinstance(result, XAdESVerifyResult)` 定位，XPath 限定 `.//xades:SignerRole/xades:ClaimedRoles/xades:ClaimedRole`；禁止对原始字节/原始树做全文档角色扫描后直接采信。
2. **显式建立信任**：生产审计通道优先使用 `x509_cert=` 带外预置签署证书，或 `ca_pem_file=` 指向内部/专用 CA，并按需设置 `cert_subject_name=`；不要在高风险场景依赖默认 certifi 信任库（任何公共 CA 证书都能通过链验证）。
3. **固化验证配置**：用 `XAdESSignatureConfiguration(expect_references=3, signature_methods=…, digest_algorithms=…, verification_time=…)` 限制引用数、算法白名单与历史验证时点；保留默认 `validate_schema=True`。
4. **应用层角色契约**：要求 `claimed_roles` 为字符串列表，校验条数上限、长度、字符集、词表/规范角色码，归一化空值与重复策略；把"声明角色"作为不可信输入进入后续授权判断，绝不直接作为权限依据。
5. **多签名文档逐签核验**：对计数器/并行签名，按 `SignatureConfiguration(location=…)` 对每个 `ds:Signature` 分别调用 `verify()`，建立"签名 → 证书 → 角色列表 → 验证时间"的逐条台账。
6. **E3 外置权威比对**：以证书身份键关联 HR/授权系统授予记录；若文档含 `CertifiedRole`/属性证书，接入专用 AC 验证（AA 链、有效期、吊销、角色映射、持有者绑定）；将外部权威证据与 E2 验证记录合并归档。
7. **保留审计证据包**：原始 XML、验证成功/失败的完整异常、所用信任锚与配置、提取的角色清单（含 `.text is None` 标记）、SignXML/lxml/cryptography 版本、运行日期；本报告 `audit-scratch/` 下的探针脚本与转录可作为行为复现与培训材料。

---

## 8. 验证记录与复现说明

- 环境：Python 3.12.3 + 临时虚拟环境（分析完成后已删除；复现探针只需 `pip install "lxml>=5.2.1,<7" cryptography`，并以 `PYTHONPATH=<工作区>` 导入仓库代码；仓库声明依赖 `lxml>=5.2.1,<7`、`cryptography>=45`）。
- 仓库测试：`PYTHONPATH=. .audit-venv/bin/python -m pytest test/test.py::TestXAdES -q` → `4 passed, 2 subtests passed`（覆盖 roundtrip、证书链 roundtrip、策略缺失报错、全部 `test/xades/*.xml` 互操作夹具含错误条件）。
- 探针脚本（均为自生成密钥/临时 CA，不读取任何外部不可信数据）：
  - `audit-scratch/probe_roles.py`：A 五角色写入形态；B 接收方提取与顺序；C/D/E 改/增/删篡改；F 载荷篡改；G 任意头衔；H 缺省/空列表；I 输入类型边界；J 实例复用；K 两个真实夹具。
  - `audit-scratch/probe_boundary.py`：L 三种信任模式；M1/M2 结构化角色内容与 schema wildcard；N  SignedProperties 外游离角色；O 返回对象字段。
- 关键观测摘录：
  - 篡改角色文本/增删/重排：`InvalidDigest: Digest mismatch for reference 1 (#SignXMLSignature…-SignedProperties…)`；篡改载荷：`reference 0 ()`；
  - 注入游离角色后验证仍 `ACCEPTED`，verified 角色为 `['Attested-Role-1', 'Attested-Role-2']`，全树扫描为 `['Attested-Role-1', 'Attested-Role-2', 'UNATTESTED-ROLE']`；
  - 私有 CA 默认信任：`InvalidCertificate`；指定 `ca_pem_file` 或钉扎叶证书：`ACCEPTED`；
  - 真实夹具：`Signature-X-UK_ASC-2.xml → ['Manager']`（内嵌 3 张证书），`factura_ejemplo2_32v1.xml → ['emisor']`（内嵌 1 张证书）。

---

## 9. 代码引用索引

| 位置 | 作用 |
|---|---|
| `signxml/xades/xades.py:87-94` | `XAdESVerifyResult`，公开的 `signed_properties` 访问点 |
| `signxml/xades/xades.py:98` | XAdES  schema 文件列表（结构校验依据） |
| `signxml/xades/xades.py:122-149` | `XAdESSigner` 构造与 `claimed_roles` 存储 |
| `signxml/xades/xades.py:134-140` | SSP annotator 链，`add_signer_role` 在列 |
| `signxml/xades/xades.py:163-194` | 构造 QualifyingProperties/SignedProperties 并追加 SignedProperties、KeyInfo 引用 |
| `signxml/xades/xades.py:196-206` | 被引用节点摘要计算（ClaimedRole 完整性的直接覆盖点） |
| `signxml/xades/xades.py:291-299` | **多个 ClaimedRole 的唯一写入实现** |
| `signxml/xades/xades.py:325-328` | 时间戳/`_verify_signing_time` 未实现（TODO + pass） |
| `signxml/xades/xades.py:349-394` | SigningCertificate(V2) 摘要与 KeyInfo/钉扎证书绑定校验 |
| `signxml/xades/xades.py:396-417` | 可选签名策略标识校验（唯一的 XAdES 属性内容断言示例） |
| `signxml/xades/xades.py:419-426` | XAdES 属性验证汇总；**不含任何角色检查** |
| `signxml/xades/xades.py:428-474` | `XAdESVerifier.verify`：强制 X509、选取 SignedProperties 结果并包装 |
| `signxml/verifier.py:39-118` | `SignatureConfiguration`（信任、location、引用数、算法白名单、验证时点） |
| `signxml/verifier.py:121-141` | `VerifyResult` 数据结构 |
| `signxml/verifier.py:417-720` | 通用 XMLDSig 验证主流水线 |
| `signxml/verifier.py:722-767` | 单引用变换/摘要校验与"只返回被签名 XML" |
| `signxml/verifier.py:769-779` | schema 校验循环 |
| `signxml/signer.py:104-153` | `XMLSigner` 默认 C14N 1.1 等配置与 `sign` 入口 |
| `signxml/signer.py:493-533` | SignedInfo/Reference 构建与引用摘要 |
| `signxml/util/__init__.py:36-46` | 命名空间常量（`xades` = v1.3.2） |
| `signxml/util/__init__.py:217-301` | X.509 证书链验证器（certifi 默认信任库、KeyUsage 策略） |
| `signxml/xades/schemas/XAdES.xsd:333-351` | `SignerRole`/`ClaimedRolesListType`/`CertifiedRolesListType` 定义 |
| `signxml/xades/schemas/XAdES01903v132-201601.xsd:367-417` | SignerRoleV2、CertifiedRoleTypeV2（属性证书）、SignedAssertions 定义 |
| `test/test.py:1970-2051` | `TestXAdES` 与单角色 roundtrip（未断言角色内容） |
| `test/test.py:2066-2114` | 全部 XAdES 互操作夹具验证（含两个 ClaimedRole 真实文件） |
| `README.rst:289-325` | 官方 XAdES 用法与 `signed_properties` 访问示例 |

---

*本报告基于对 v5.4.0 源码的静态阅读与上述探针的实测结果；探针脚本与原始转录保留在 `audit-scratch/` 以供复核。报告中的安全边界结论随代码版本变化，升级 SignXML 后应重新核对第 2、4、6 节。*
