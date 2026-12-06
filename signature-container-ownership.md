# 签章容器归属分析：enveloped / enveloping / detached

> 范围：本仓库 SignXML（当前分支 `task/865`，基线 `v5.4.0`，commit `2786396`）。
> 目的：面向**签章归档的迁移与复核**，比较三种签名布局中业务正文与 `ds:Signature` 节点的父子关系、关键属性位置，给出"如何判定被签原文归属"的可操作方法，并明确：**封装布局是容器拓扑，不是验签结论**。
> 核对方式：通读 `signxml/` 签名/验证/处理器实现与 `test/test.py` 相关用例；使用仓库代码实际生成三种 HMAC 签名并执行 `XMLVerifier.verify`；复现命名空间上下文对迁移的影响；运行 8 个相关仓库测试全部通过。

---

## 1. 核心结论（先读）

1. **三种布局是"签名与原文如何组装"的构造方式**，由签名端参数 `XMLSigner(method=...)` 选择，枚举定义在 `signxml/algorithms.py:12`（`SignatureConstructionMethod`），公开别名为 `signxml.methods`（`signxml/__init__.py:14`）。
2. **验签端不接收、也不需要"布局"参数**：`XMLVerifier.verify()` 的签名里没有 `method`（`signxml/verifier.py:417`）。验证只依赖签名 XML 自身声明的 `ds:Reference@URI`、`ds:Transforms`、`DigestValue`、`SignedInfo` 规范化结果与 `SignatureValue`。因此"这是 enveloped/enveloping/detached"是**结构分类信息**，不是、也不能代替**密码学验签结果**。
3. **判定原文归属的唯一权威链路**是：
   `Reference@URI` → `XMLSignatureProcessor._resolve_reference`（`signxml/processor.py:164`）定位节点 → `XMLVerifier._apply_transforms`（`signxml/verifier.py:272`，含 enveloped 摘除自身）→ C14N → 与 `DigestValue` 比对（`signxml/verifier.py:750`）；
   随后再对 `SignedInfo` 的规范化字节做 `SignatureValue` 密码学校验（`signxml/verifier.py:599`、`658-686`）。
   `VerifyResult.signed_xml` / `signed_data`（`signxml/verifier.py:121-141`、`753-767`）是"实际被签的字节/节点"的权威回显，复核应以它为准，而不是以归档包里业务节点的位置或布局名称为准。
4. **父子关系直接影响迁移与复核**：
   - `#fragment` 引用是**相对于提交给 `verify()` 的整棵文档树**解析的；detached 的 `ds:Signature` 单独归档时，默认的 `#业务Id` 在签名树内无法解析，必须合包或改用外部 URI + `uri_resolver`。
   - enveloped 的签章是业务树的后代，摘要前要靠 enveloped 变换把"活动签章节点"摘除；enveloping 的正文是 `ds:Signature/ds:Object` 的后代，签名树自包含；detached 的正文在签名子树之外（同文档兄弟或外部对象）。
   - 迁移中把签名移动到带额外命名空间声明的新包裹节点下、且使用**非独占 C14N** 时，`SignedInfo` 的规范化字节可能改变，导致 `SignatureValue` 校验失败（实测复现，见 §6.2）。迁移后必须重新验签。
5. 实测对照：同一业务正文用三种布局签名均验证通过；保持布局不变而篡改业务正文，三种布局都抛 `InvalidDigest`；篡改 `SignatureValue` 抛密码学 `InvalidSignature`。布局与真伪是两个正交维度。

---

## 2. 三种构造在实现中的定义

`SignatureConstructionMethod`（`signxml/algorithms.py:12-37`）：

| 成员 | 枚举值 | 是否会作为算法标识写入 XML | 标准语义（枚举文档串） |
|---|---|---|---|
| `enveloped` | `http://www.w3.org/2000/09/xmldsig#enveloped-signature` | **是**，即 Reference 下 `ds:Transform@Algorithm` 的 enveloped 变换 URI | 签名覆盖"包含签名自身作为元素"的 XML 内容，内容提供文档根 |
| `enveloping` | `enveloping-signature`（内部短标签） | **否** | 签名覆盖签名自身 `ds:Object` 内的内容，经 Reference（片段或变换）标识 |
| `detached` | `detached-signature`（内部短标签） | **否** | 签名覆盖 `Signature` 元素之外的内容，经 URI/变换标识；包括同文档中 Signature 与数据为兄弟节点的情形 |

关键实现事实：

- 只有 `enveloped` 的枚举值是 W3C 标准 URI，并且它被**双重使用**：既是签名端选择分支的判据，又被写成 Reference 的第一个 `ds:Transform`（`signxml/signer.py:475-478`）；验签时该 URI 在 `_apply_transforms` 中被特判为"摘除签名节点"（`signxml/verifier.py:292、305-310`）。
- `enveloping` / `detached` 的枚举值只是 SignXML 内部标签，**不会出现在任何生成的 XML 中**。序列化后的签名里，布局痕迹只能从结构和 Reference/Transform 推断（§5.3）。
- 构造分支集中在 `XMLSigner._unpack`（`signxml/signer.py:419-469`），返回四元组 `(sig_root, doc_root, c14n_inputs, references)`：
  - `sig_root`：`ds:Signature` 树，最终承载 `SignedInfo/SignatureValue/KeyInfo/Object`；
  - `doc_root`：最终作为 `sign()` 返回值候选的树（enveloped 返回它，其余返回 `sig_root`，见 `signxml/signer.py:351`）；
  - `c14n_inputs`：每个 Reference 实际计算摘要的节点（**可能是与返回树不同的独立副本**）；
  - `references`：归一化 URI 后的引用列表。

---

## 3. 三种布局的节点关系（含实测树）

下例业务正文为（实测脚本使用，HMAC-SHA256 + 独占 C14N 输出）：

```xml
<arc:Invoice xmlns:arc="https://example.org/archive" Id="inv-2026-0001" version="1">
  <arc:Party name="Acme Corp"/>
  <arc:Amount currency="CNY">1000.00</arc:Amount>
  <arc:Title>签章归档业务正文</arc:Title>
</arc:Invoice>
```

### 3.1 enveloped（默认布局）—— 签章是业务正文树的后代

实测 `sign(method=methods.enveloped)` 的返回根是 `arc:Invoice`，树轮廓：

```text
<arc:Invoice> @Id='inv-2026-0001' @version='1'
  <arc:Party> @name='Acme Corp'
  <arc:Amount> @currency='CNY' text='1000.00'
  <arc:Title> text='签章归档业务正文'
  <ds:Signature>
    <ds:SignedInfo>
      <ds:CanonicalizationMethod> @Algorithm='.../xml-exc-c14n#'
      <ds:SignatureMethod> @Algorithm='.../hmac-sha256'
      <ds:Reference> @URI='#inv-2026-0001'
        <ds:Transforms>
          <ds:Transform> @Algorithm='.../xmldsig#enveloped-signature'
          <ds:Transform> @Algorithm='.../xml-exc-c14n#'
        <ds:DigestMethod> @Algorithm='.../xmlenc#sha256'
        <ds:DigestValue>
    <ds:SignatureValue>
```

构造要点（`signxml/signer.py:421-451`）：

- 输入必须是 XML 元素（字符串/字节直接报错 `When using enveloped signature, **data** must be an XML element`，`signer.py:422-423`）。
- 无占位符时，新建的 `ds:Signature` 被 `doc_root.append(sig_root)` 挂到业务根的**末尾成为子节点**（`signer.py:432-433`）。
- 若业务文档中预置了 `<ds:Signature Id="placeholder"></ds:Signature>`，则生成的签名**原地替换**该占位符：`sig_root = signature_placeholders[0]` 并删除其 `Id` 属性（`signer.py:434-436`）；同时在摘要输入副本中把占位符摘除（`signer.py:437-441`，摘除逻辑 `_remove_sig`，`signxml/util/__init__.py:304-335`，保留 tail 文本）。占位符可以位于深层（仓库样例 `test/example2.xml` 中位于 `<data><security><ds:Signature Id="placeholder"/>`）。占位符超过一个报 `Enveloped signature input contains more than one placeholder`（`signer.py:442-443`）。
- 默认 Reference URI 取自摘要输入根的 `Id`/`ID`：有则 `#<id>`，无则空串 `""`（`signer.py:445-451`）。空 URI 在验签时解析为**验证文档根本身**（`processor.py:168-169`）。
- 摘要不是对"含签章的返回树"直接计算：默认路径下 `c14n_inputs = [self.get_root(data)]` 是**另一份干净副本**（`signer.py:429`，`get_root` 经序列化/反序列化复制，`processor.py:64-74`）；显式 `reference_uri` 时则对解析到的引用节点再复制（`signer.py:411-417`）。
- Transform 链固定以 enveloped 变换开头，再追加引用 C14N（除非 `exclude_c14n_transform_element=True`），见 `signer.py:475-480`；默认两个 Transform 由测试固化（`test/test.py:1543-1558`）。
- 验签时 enveloped 变换把**当前活动的 Signature 节点**从 payload 中移除（`verifier.py:305-310`），随后再做 C14N——所以签名节点自身不参与摘要。实测验证通过后 `VerifyResult.signed_xml` 的根是 `arc:Invoice`，且其中找不到任何 `ds:Signature`（与 `test/test.py:565-568` 的断言一致）。
- 真实互操作样例：`test/interop-modern/phaos-xmldsig-three.modern/signature-rsa-enveloped.xml` 的根是业务元素 `<player>`，`Reference URI=""`，`Transforms` 中只有 enveloped 变换（引用 C14N 由末端隐式 C14N / `default_reference_c14n_method` 兜底，`verifier.py:326-331`、`101-108`）。

关系示意：

```text
<BusinessRoot Id="...">                 ← Reference 目标（URI="" 或 "#...Id"）
  <业务子节点 .../>
  [<任意深层路径>]
  <ds:Signature>                         ← 活动签章：摘要前被 enveloped 变换摘除
     <ds:SignedInfo>...<ds:Reference>...
     <ds:SignatureValue/>
     <ds:KeyInfo>...（证书/密钥可选）
  </ds:Signature>
</BusinessRoot>
```

### 3.2 enveloping —— 业务正文是 `ds:Signature/ds:Object` 的后代

实测 `sign(method=methods.enveloping)` 的返回根就是 `ds:Signature`：

```text
<ds:Signature>
  <ds:SignedInfo>
    <ds:CanonicalizationMethod> @Algorithm='.../xml-exc-c14n#'
    <ds:SignatureMethod> @Algorithm='.../hmac-sha256'
    <ds:Reference> @URI='#object'
      <ds:Transforms>
        <ds:Transform> @Algorithm='.../xml-exc-c14n#'
      <ds:DigestMethod> @Algorithm='.../xmlenc#sha256'
      <ds:DigestValue>
  <ds:SignatureValue>
  <ds:Object> @Id='object'
    <arc:Invoice> @Id='inv-2026-0001' @version='1'
      <arc:Party/>
      <arc:Amount>1000.00</arc:Amount>
      <arc:Title>签章归档业务正文</arc:Title>
```

构造要点（`signxml/signer.py:461-468`、`344-346`）：

- `doc_root = sig_root`；新建 `ds:Object(Id="object")` 作为唯一摘要输入：
  - `data` 为字符串时作为 Object 的文本节点（`signer.py:464-465`，测试用例传入含 Unicode 的 `str`，`test/test.py:522`）；
  - `data` 为 XML 元素时把 `get_root(data)` 的副本 append 进 Object（`signer.py:466-467`）。
- Reference 硬编码为 `URI="#object"`（`signer.py:468`），Transforms **只有 C14N，没有 enveloped 变换**（`signer.py:481-491`）。
- Object 在 `_build_sig` 计算摘要时还是**未挂载的独立节点**；签名值写完后才 `doc_root.append(c14n_input)` 把 Object 挂到 Signature 末尾（`signer.py:344-346`）。因此最终子节点顺序为：
  `ds:SignedInfo` → `ds:SignatureValue` → `ds:KeyInfo`（证书场景由 annotator 追加，`signer.py:294-295、387-409`；HMAC 不生成 KeyInfo）→ `ds:Object[@Id='object']`，符合 xmldsig schema 的 `Signature` 内容序列。
- 验签时输入根本身就是 `ds:Signature`，`_get_signature` 直接返回根（`verifier.py:149-151`）；`#object` 在 Signature 子树内按 Id 解析到 Object（`processor.py:173-181`）。
- 实测 `VerifyResult.signed_xml` 的标签是 **`ds:Object`**（其规范化字节以 `<ds:Object xmlns:ds="..." Id="object"><arc:Invoice...>` 开头），**业务正文是 Object 的子节点**。复核业务字段时需要在 `signed_xml` 下再下钻一层，而不能直接把 `signed_xml` 当业务根断言。
- 真实样例：
  - `test/interop/enveloping-rsa-x509chain.xml`：默认（无前缀）ds 命名空间，结构为 `Signature/SignedInfo(Reference URI='#object')/SignatureValue/KeyInfo/X509Data(3 张证书链)/Object[@Id='object']`；
  - `test/interop-modern/phaos-xmldsig-three.modern/signature-ecdsa-enveloping.xml`：`Object[@Id='object-0']` 内嵌 `<player>...`，Reference 带 `Type="...#Object" URI="#object-0"`（第三方工具的命名习惯，SignXML 自身生成的是 `#object` 且不带 Type）。

关系示意：

```text
<ds:Signature>                            ← sign() 返回根；验签输入根
  <ds:SignedInfo><ds:Reference URI="#object"> ...
  <ds:SignatureValue/>
  <ds:KeyInfo>...（可选）
  <ds:Object Id="object">                ← Reference 目标（签章拥有的容器）
     <BusinessRoot>...业务正文...</BusinessRoot>
  </ds:Object>
</ds:Signature>
```

### 3.3 detached —— 正文在 Signature 子树之外

实测 `sign(method=methods.detached)` 的返回根只有 `ds:Signature`（树轮廓到 `ds:SignatureValue` 为止，**不含业务正文、不含 Object**）：

```text
<ds:Signature>
  <ds:SignedInfo>
    ...
    <ds:Reference> @URI='#inv-2026-0001'
      <ds:Transforms>
        <ds:Transform> @Algorithm='.../xml-c14n11'     ← 无 enveloped Transform
      <ds:DigestMethod> @Algorithm='.../xmlenc#sha256'
      <ds:DigestValue>
  <ds:SignatureValue>
```

构造要点（`signxml/signer.py:452-460`）：

- `doc_root = self.get_root(data)` 是业务文档的独立副本，但 `sign()` 对 detached 返回 `sig_root`（`signer.py:351`），**业务树不包含在返回产物中**，归档方必须自行保存原文并建立 URI→原文的对应关系。
- 未显式给 `reference_uri` 时，默认 URI 为 `#<data 的 Id，否则 ID，再否则 "object">`（`signer.py:454-456`）。注意兜底字符串 `"object"` 只是 URI 名，detached **不会**像 enveloping 那样创建 `ds:Object`。
- 显式 `reference_uri` 支持字符串或 `SignatureReference` 列表（`signer.py:377-385`）。对裸 URI（如测试里的 `"URI"`），签期会先尝试按 `#URI` 在业务树解析（`signer.py:414`）；解析失败时捕获 `InvalidInput` 并**回退为对整份 data 计算摘要**，而 Reference 保留原始（非片段）URI（`signer.py:457-460`；测试用法见 `test/test.py:536、547-555`）。

原文归属的三种供给通道（验签侧 `_resolve_reference`，`processor.py:164-188`）：

1. **同文档片段 `#id`**：在 `verify(data)` 传入的整棵树内，按 `id_attributes = ("Id", "ID", "id", "xml:id")` 顺序用 XPath `//*[@*[local-name()='<attr>']=$uri]` 查找；命中多个报 `Ambiguous reference URI`，全部未命中报 `Unable to resolve reference URI`（`processor.py:173-181`、`106`）。**此通道不调用 `uri_resolver`**——实测给 signature-only 的 detached 传 `#inv-2026-0001` 即使提供 resolver 仍报 `Unable to resolve reference URI`。
2. **外部/非片段 URI**（如 `http://...`、`archive://...`）：必须给 `XMLVerifier.verify(uri_resolver=callable)`，由归档/迁移系统从存储取回节点或字节（`processor.py:182-188`；文档 `verifier.py:513-517`）。真实互操作样例 `test/interop-modern/phaos-xmldsig-three.modern/signature-rsa-detached.xml` 的 Reference 就是 `URI="http://www.ietf.org/rfc/rfc3161.txt"`，且签名使用默认 ds 命名空间。
3. **空 URI `""`**：解析为验证输入根（`processor.py:168-169`），常见于 enveloped 与 Manifest 内部引用。

归档合包的仓库标准形态（同文档兄弟）：

```python
# test/test.py:322-325 —— 注释/同文档用例中的 detached 合包
container = etree.Element("root")
container.extend([root, signed])      # 业务根 + ds:Signature 成为兄弟
signed = container
XMLVerifier().verify(signed, ...)
```

SignatureProperties 用例给出的归档拼接顺序是 **Signature 在前、业务文档在后**，外包无命名空间 `<root>`，并以 `expect_references=2` 复核（`test/test.py:1454-1465`）：

```python
fulldoc = b"<root>" + etree.tostring(signature) + etree.tostring(doc) + b"</root>"
XMLVerifier().verify(etree.fromstring(fulldoc), x509_cert=cert, expect_references=2, ...)
```

可选的签章属性（detached 专用）：传入 `signature_properties` 时会追加一个 `URI="#prop"` 的 Reference、一个 C14N 输入，以及最终挂到 Signature 末尾的 `ds:Object[@Id="prop"] > ds:SignatureProperties > ds:SignatureProperty[@Id, @Target] > 业务属性节点`（`signer.py:279-284、348-349、535-550`）。此时一个签名含两个 Reference：业务原文与签章属性各自有摘要。

关系示意（同文档兄弟合包）：

```text
<ArchiveBundle>                          ← 复核时传入 verify() 的归档树
  <BusinessRoot Id="inv-2026-0001">...    ← Reference "#inv-2026-0001" 目标（兄弟）
  <ds:Signature>
    <ds:SignedInfo><ds:Reference URI="#inv-2026-0001"> ...
    <ds:SignatureValue/>
    <ds:KeyInfo>...（可选）
    <ds:Object Id="prop">...SignatureProperties...   ← 可选，第二个 Reference "#prop"
  </ds:Signature>
</ArchiveBundle>
```

---

## 4. 三种布局属性位置对照表

| 维度 | enveloped | enveloping | detached |
|---|---|---|---|
| 选择方式 | `XMLSigner(method=methods.enveloped)`（**默认**，`signer.py:106`） | `method=methods.enveloping` | `method=methods.detached` |
| 枚举值是否写入 XML | 是，作为 enveloped Transform 的 `Algorithm` URI | 否（内部标签） | 否（内部标签） |
| `sign()` 返回根 | **业务文档根**（`signer.py:351`） | `ds:Signature` | `ds:Signature`（正文不在返回树） |
| Signature 与正文的父子关系 | Signature 是业务根的**后代**（根末尾子节点，或替换深层 placeholder） | 正文是 Signature 内 `ds:Object` 的**后代** | 正文在 Signature 子树**之外**：同文档兄弟/其他节点，或外部对象 |
| 业务根 `Id/ID` 的角色 | 默认 Reference 目标来源：有 Id→`#Id`，无→`""`（`signer.py:445-451`） | 不被默认引用使用；业务根 Id 只是 Object 内子树属性 | 默认 Reference 目标：`#<Id/ID 或 "object">`（`signer.py:454-456`） |
| `ds:Reference@URI` 典型值 | `""` 或 `#<业务根Id>`；显式 `reference_uri` 归一化为 `#...`（`signer.py:414`） | 固定 `#object`（第三方样例可用 `#object-0` 并带 `Type`） | `#<业务Id>`（片段，树内解析）或外部 URI（resolver 解析）；dummy URI 模式保留裸 URI |
| Reference 的 Transform 链 | **首项必为** `.../xmldsig#enveloped-signature`，其后为引用 C14N（默认含） | 仅引用 C14N（默认含） | 仅引用 C14N（默认含）；可带 `ec:InclusiveNamespaces PrefixList` |
| 布局在 XML 中的可识别痕迹 | enveloped Transform URI；Signature 位于业务树内 | `ds:Signature/ds:Object[@Id]` 内嵌正文 + Reference 指向该 Object；无 enveloped Transform | Reference 目标落在 Signature 子树外；无内嵌正文 Object（属性 Object 除外） |
| `ds:Object` 承载正文？ | 否 | **是**，`Object[@Id="object"]` 是 Signature 末位子节点 | 否（仅 `signature_properties` 时有 `Object[@Id="prop"]`） |
| `ds:Signature@Id` | SignXML 生成时不设置；placeholder 上的 `Id="placeholder"` 会被删除（`signer.py:436`）；XAdES 层会给 Signature 赋 Id | 同左 | 同左 |
| `ds:DigestValue` 位置 | `Signature/SignedInfo/Reference/DigestValue`（三种布局相同） | 同左 | 同左 |
| `ds:SignatureValue` 位置 | `Signature` 下、`SignedInfo` 之后 | 同左；证书场景其后还有 `KeyInfo`、`Object` | 同左；证书场景其后有 `KeyInfo`，可选 `Object[@Id=prop]` |
| `KeyInfo/X509Data` 位置 | `Signature` 子节点（`SignatureValue` 之后）；HMAC 不生成 | 同左 | 同左 |
| 验签时 `VerifyResult.signed_xml` | 摘除 Signature 并规范化后的**业务根** | 规范化后的 **`ds:Object`**（业务正文是其子节点） | 解析到的业务节点（片段）或外部字节规范化后的 XML |
| 自包含程度 | 归档单个 XML 即含正文+签章 | 单个 `ds:Signature` XML 自包含正文 | 签章与正文分离，需合包或外部存储+resolver |
| 仓库典型样例 | `test/example2.xml`（placeholder）、`test/interop-modern/.../signature-rsa-enveloped.xml` | `test/interop/enveloping-rsa-x509chain.xml`、`.../signature-ecdsa-enveloping.xml` | `.../signature-rsa-detached.xml`（外部 URI）、`test/base64-detached.xml` |

---

## 5. 如何判断"原文归属"（复核判定流程）

### 5.1 不要从布局名称推断归属，沿 Reference 走校验链

`verify()` 对每个 Reference 执行（`verifier.py:722-767`）：

1. 在**本次验证输入树**中重新定位活动 Signature（`verifier.py:732`，`_get_signature` 按 `SignatureConfiguration.location` 找；默认 `.//` 任意深度，`verifier.py:56-63、149-153`）。
2. `_resolve_reference(root, reference, uri_resolver)`（`verifier.py:736`；规则见 §3.3 三通道）。
3. 同文档引用（URI 为 `""` 或 `#...`）先剥离注释节点（`verifier.py:739-741`；注释是否被签取决于 C14N 是否 `WithComments`，见 `test/test.py:273-333`）。
4. 按 `Transforms` 文档顺序执行变换（`verifier.py:272-331`），包括：
   - base64 解码变换（`verifier.py:285-291`）；
   - XML 变换前先把字节流解析为 XML 并拒绝 Manifest（`verifier.py:299-302`）；
   - **enveloped 变换摘除活动 Signature**（`verifier.py:305-310`）；
   - C14N 变换输出规范化字节；跨重新解析用节点身份 + `signature_index` 保持"活动 Signature"的同一性（`verifier.py:314-319`）；
   - 链末若仍是节点，再按 `config.default_reference_c14n_method`（默认 C14N 1.1）做一次隐式规范化（`verifier.py:326-331`）。
5. 比对 `DigestValue` 与 `_get_digest(payload_c14n, digest_alg)`，不符抛 `InvalidDigest`（`verifier.py:747-751`）。
6. 用规范化字节重新解析得到 `signed_xml`，连同 `signed_data` 装入 `VerifyResult` 返回；代码注释明确："We return the signed XML (and only that) to ensure no access to unsigned data happens."（`verifier.py:753-767`）。

在 Reference 摘要全部通过前后，外层还有一道独立校验：`c14n(SignedInfo)` 与 `SignatureValue` 的密码学验证（RSA/ECDSA/DSA/ML-DSA/HMAC，`verifier.py:599-698`），以及证书链/有效期/主体信任校验（`verifier.py:603-674`）。

### 5.2 复核时的"原文归属"确认清单

1. **准备完整验证输入**：
   - enveloped/enveloping：直接传归档的整份 XML（enveloping 的根即 Signature）。
   - detached 片段引用：传包含业务节点与 Signature 的合包树（采用 §3.3 的兄弟合包约定），不要只传 Signature 片段。
   - detached 外部 URI：提供 `uri_resolver` 从归档库取回原文；resolver 返回 `_Element` 或 bytes 均可（`processor.py:185-187`）。
2. **实际调用 `XMLVerifier().verify(...)`**，并显式建立信任：固定 `x509_cert` / `ca_pem_file` / `cert_subject_name`，或 HMAC 的 `hmac_key` + `SignatureConfiguration(require_x509=False)`；用 `signature_methods`/`digest_algorithms` 白名单限制算法；多引用设 `expect_references`（`verifier.py:39-115、712-720`）。
3. **以返回结果确认归属**：单引用得到一个 `VerifyResult`，多引用（`expect_references` 非 1）得到列表。对每项断言：
   - `res.signed_xml` 的根标签/命名空间/`Id`/业务关键字段就是归档应有的原文（"See what is signed" 最佳实践，`verifier.py:443-474`）；
   - enveloped 的 `signed_xml` 不含 `ds:Signature`（仓库自测断言模式 `test/test.py:565-568`）；
   - enveloping 的 `signed_xml` 是 `ds:Object`，需下钻到业务子节点断言；
   - 对 Signature 的期望父路径用 `SignatureConfiguration(location=...)` 约束（例如 SAML Assertion 内签名用 `location="./{...}Assertion/"`，`verifier.py:460-469`），防止"有效签名 + 被替换的指向数据"。
4. **失败按层定位**，不要笼统记为"签章无效"：
   - `InvalidInput`（Unable to resolve reference / External URI dereferencing is not configured / Ambiguous / Unsupported transform / Manifest not supported）→ 归属解析或配置问题；
   - `InvalidDigest`（`Digest mismatch for reference i (URI=...)`）→ 解析到的原文或变换/规范化结果与签名时不一致（正文被改、空白/前缀/命名空间上下文变化、变换链差异）；
   - `InvalidSignature`（Signature verification failed / Signature mismatch (HMAC)）→ `SignedInfo` 规范化字节或签名值/密钥问题（§6.2 的迁移上下文陷阱也落在此类）；
   - `InvalidCertificate` → 证书链/有效期/信任问题。

可直接用于归档巡检的归属追踪片段：

```python
from lxml import etree
from signxml import XMLVerifier, SignatureConfiguration
from signxml.util import namespaces

DS = namespaces.ds
verifier = XMLVerifier()
config = SignatureConfiguration(...)          # 信任与算法白名单
root = verifier.get_root(archive_bytes)      # archive_bytes 为完整归档包
sig = verifier._get_signature(root)           # 按 config.location 定位活动签章
for ref in sig.findall("./ds:SignedInfo/ds:Reference", namespaces=namespaces):
    uri = ref.get("URI")
    target = verifier._resolve_reference(root, ref, uri_resolver=resolver)
    # 计算 Signature 与目标的拓扑关系（归档编目用）
    if target is sig:
        relation = "target==Signature"
    elif sig in target.iterancestors():
        relation = "目标是 Signature 后代(enveloping/Object)"
    elif target in sig.iterancestors():
        relation = "目标是 Signature 祖先(enveloped 宿主)"
    elif target.getparent() is sig.getparent():
        relation = "目标与 Signature 是兄弟(detached 同文档)"
    else:
        relation = "跨子树/外部 resolver 提供(detached 外部)"
    transforms = [t.get("Algorithm") for t in
                  ref.findall("./ds:Transforms/ds:Transform", namespaces=namespaces)]
    print(uri, relation, transforms)

results = XMLVerifier().verify(archive_bytes, expect_config=config,
                               hmac_key=..., x509_cert=..., uri_resolver=resolver)
```

### 5.3 布局的结构识别启发式（仅用于归档编目，识别后仍须验签）

| 观察到的结构 | 归类 | 注意 |
|---|---|---|
| `ds:Reference` 的 Transforms 含 `.../xmldsig#enveloped-signature` | enveloped | 变换可与 C14N/XPath 等组合；Signature 可能在文档深层（placeholder 落点） |
| 根/被检节点是 `ds:Signature`，其下 `ds:Object[@Id]` 内含业务节点，Reference 指向该 Object，且无 enveloped Transform | enveloping | 第三方可能用 `Object[@Id='object-0']` + `Reference@Type` |
| Reference 的 `#id` 在 Signature 子树之外解析到同文档节点，或 URI 为外部地址，Signature 内无正文 Object | detached | 同文档兄弟是标准形态；SignatureProperties 的 `#prop` Object 不算正文容器 |
| 一个 Signature 含多个 Reference，且混合上述指向（如 XAdES 的 `#xades-...` SignedProperties、`#manifest`） | 混合/扩展布局 | 布局应**按 Reference 分别记录归属**；`ds:Manifest` 本库直接拒绝验证（`verifier.py:333-335`、`test/test.py:173-189、2076-2083`） |

---

## 6. 为什么封装方式不能当作验签结果

### 6.1 API 与数据结构两个层面的证据

- **API 层面**：只有签名器知道布局（`XMLSigner.__init__(method=...)`，`signer.py:104-115`，非法值抛 `Unknown signature construction method`）；验证器没有 method 入参，也没有"期望布局"配置项（`SignatureConfiguration` 字段见 `verifier.py:39-115`，只有 `location` 描述 Signature 的 XPath 位置，不声明 enveloped/enveloping/detached）。
- **返回值层面**：`VerifyResult` 只有 `signed_data`、`signed_xml`、`signature_xml`、`signature_key`（`verifier.py:121-141`），**没有 construction method / layout / verified-layout 字段**。验证结论是"每个 Reference 摘要匹配 + SignedInfo 签名密码学校验通过 + 证书可信"。
- **XML 层面**：三种布局的 Signature 内部同构（`SignedInfo/Reference/DigestValue/SignatureValue/KeyInfo`），布局差异只在 Reference 指向哪里、有没有 enveloped 变换、正文是否包在 Object 里。布局是**编排信息**，安全性全部由摘要与签名承载。

### 6.2 实测对照：布局相同不代表有效，布局不同不影响通过

在本仓库代码上实测（业务正文见 §3）：

| 实验 | 结果 |
|---|---|
| 三种布局分别 HMAC-SHA256 签名并按各自正确方式验证（enveloped/enveloping 直接验返回树；detached 用兄弟合包 / resolver） | 全部 `VERIFY OK`，`signed_xml` 分别为业务根 / `ds:Object` / 业务节点 |
| 保持 enveloped 布局结构，把正文 `签章归档业务正文` 改为 `被篡改正文`（RSA+证书产物同理） | `InvalidDigest: Digest mismatch for reference 0 (#inv-2026-0001)` |
| 改写 `DigestValue` 文本 / 反转 SignatureValue 字节 | 密码学 `InvalidSignature`（仓库矩阵用例 `test/test.py:590-601`） |
| 用错误 HMAC 密钥 | `InvalidSignature: Signature mismatch (HMAC)`（`test/test.py:606-609`） |
| 仓库负面互操作样例 `signature-rsa-enveloped-bad-digest-val.xml`、`signature-rsa-enveloped-bad-sig.xml` 等 | 验证分别失败（`test/test.py:1047-1062`） |

反过来，结构上"看起来是 enveloped"而摘要不匹配的归档件，以及"看起来是 detached"但 Reference 摘要同样受保护的件，都说明**布局形状既不是通过的充分条件，也不是失败的原因**。

### 6.3 迁移相关的一个真实陷阱：命名空间上下文与 C14N

这是"父子关系影响复核"在本实现中最需要归档迁移注意的一点，已实测复现。

- 签名值保护的是 `c14n(SignedInfo)`（`verifier.py:599-601` 计算、`658-685` 校验）。
- 验签开始时，会把定位到的 Signature 子树序列化再解析成隔离副本：`signature = self._fromstring(self._tostring(signature_ref))`（`verifier.py:567-568`；注释说明深拷贝不能保留 root 级命名空间，故采用往返）。
- SignXML 的 C14N 对非独占算法会把节点重新序列化为独立文档再规范化，注释明确指出"XML serialization preserves inherited namespace bindings, including unused ones"（`processor.py:144-147`）；子树 C14N 保留祖先未使用命名空间声明的行为由 `test_subtree_c14n_namespaces` 固化（`test/test.py:1502-1531`，例如祖先 `<r xmlns="urn:a" xmlns:p="urn:unused">` 的 `p` 声明会出现在子节点 `a` 的规范化结果中）。

实测矩阵（detached，HMAC，默认 C14N 1.1 与独占 exc-c14n 各一组；包裹分别为带额外 `xmlns:arc` 声明的 `<arc:Bundle>` 和无命名空间 `<Bundle>`）：

| 签名 C14N | 迁移合包方式 | 验签结果 |
|---|---|---|
| C14N 1.1（非独占） | 放入声明了额外 `xmlns:arc` 的 `<arc:Bundle>`（arc 未被 Signature 子树使用） | **失败** `InvalidSignature: Signature mismatch (HMAC)`；对比签时 `c14n(SignedInfo)` 仅含 `xmlns:ds`，验签侧多出 `xmlns:arc` |
| C14N 1.1 | 放入无命名空间 `<Bundle>` | 通过 |
| 独占 exc-c14n | 放入带额外 `xmlns:arc` 的包裹 | 通过（独占规范化只纳入实际使用的前缀） |
| 独占 exc-c14n | 无命名空间包裹 | 通过 |

enveloped 产物同样：保持原业务根验证通过；把整个已签名文档再套一层带新命名空间声明的外层 wrapper（C14N 1.1）→ SignedInfo 校验失败。

**迁移对策**（与仓库测试/文档的既有约定一致）：

1. 容器重组、换根、加包裹、改前缀、重新缩进后，**一律重新跑 `verify()`**；不能因"业务文本没变"就认定签名仍有效。
2. detached 同文档合包优先采用仓库测试的**无命名空间 wrapper**（`test/test.py:323`、`1462` 的 `<root>`）。
3. 若归档包裹必须使用命名空间前缀，签名时通过 `signer.namespaces` 预置与包裹一致的映射，使 Signature 自身就携带该声明——`test_signature_properties_with_detached_method_re_enveloping` 正是此模式：`signer.namespaces["ns0"] = "http://enveloping.namespace"` 后用 `<ns0:root xmlns:ns0="...">` 合包（`test/test.py:1467-1483`；命名空间配置说明见 `README.rst:251-264` 与 `signer.py:132-145` 的 `_ds_tag`）。
4. 或在签名时选用独占 XML C14N（`CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0*`），降低外层无关命名空间的影响。
5. 签名后不要 pretty-print、不要增删空白或调整前缀（`README.rst:265-266`）；这类变化在非独占 C14N 下可能改变规范化字节。
6. 该陷阱表现为 **`InvalidSignature`（SignedInfo 层）而非 `InvalidDigest`（Reference 层）**，复核排障时应先区分这两层。

### 6.4 多签章、嵌套签章与归档元数据

- 一个归档文档可含多个 `ds:Signature`（会签/ countersignature）。默认 `location=".//"` 取文档中第一个；复核特定签章用 `SignatureConfiguration(location=...)` 给父路径（`verifier.py:56-63`）；多个 Reference 用 `expect_references` 控制返回列表（`verifier.py:65-69、712-720`）。
- **enveloped 变换只摘除"当前活动的那个 Signature"**：变换过程用节点身份跟踪活动签名并在重新解析后按索引找回（`verifier.py:302-303、314-317`）。`test_reference_transform_isolation`（`test/test.py:288-311`）构造了业务根占位符 + 被引用子节点 `item` 内另一个 `<ds:Signature Id="other"/>`，验证后者**保留在** `signed_xml` 中且其注释被剥离。迁移拆分/合并多签章文档时必须逐个 Signature 复核，不能假设"文档里所有 Signature 都会被摘除"。
- XAdES 归档元数据（`signxml/xades/xades.py`）是 XMLSignature 的子类扩展：`XAdESSigner(XAdESProcessor, XMLSigner)`（`xades.py:102-153`，`super().__init__(**xml_signer_args)` 透传 `method` 等参数），`XAdESVerifier.verify` 包装 `XMLVerifier.verify`（`xades.py:318、428-455`）。XAdES 的 `xades:QualifyingProperties` 放在 Signature 内的 `ds:Object` 中，并由独立 Reference（如 `#xades-id-...`，`Type="...#SignedProperties"`）覆盖；归档时间戳/证书/DataObjectFormat 不改变"沿 Reference URI 判定原文归属"的规则。样例 `test/xades/xades-with-enveloped-manifest.xml` 同时展示了 enveloped 业务引用、XAdES SignedProperties Object 与 `ds:Manifest` Object 的混合结构；但含 `ds:Manifest` 的件会被验证器拒绝（`test/test.py:2080-2083`），迁移复核遇到 Manifest 需走支持 Manifest 的流程或先做合规转换。
- 注释节点：同文档 Reference 在变换前统一 `strip_tags(Comment)`（`verifier.py:739-741`），而带 `#WithComments` 的 C14N 又可能保留注释——注释是否受保护取决于算法与路径；`VerifyResult.signed_xml` 会按规范化结果回显，复核时不要信任回显之外的原始注释。

---

## 7. 归档迁移/复核落地建议

1. **归档编目字段与验签结论分离存储**：
   - 布局分类（enveloped/enveloping/detached/混合）、Signature 在归档包中的 XPath/父节点、每个 `Reference@URI` 及其解析通道（树内片段 / resolver 外部）、Transform 链、C14N 算法；
   - 复核结论（通过/失败、失败层级与异常类型、签名证书主体/序列号、`signature_key`、复核时间）。
   布局是元数据，结论只能来自 `verify()`。
2. **迁移保持可验证拓扑**：优先保留"签名时的字节与命名空间上下文"；detached 用稳定的无命名空间兄弟合包或外部 URI+resolver；enveloped 保持 Signature 落点（根直接子节点或 placeholder 路径）并在 `location` 中登记；enveloping 整体搬运 Signature 即可自包含，但业务断言要下钻到 `Object` 子节点。
3. **迁移后全量重验**：对每个 Signature、每个 Reference 执行验证并断言 `signed_xml` 的业务身份（根标签、`Id`、关键业务字段、期望父路径）；多引用/多签章设置 `expect_references`。
4. **信任与算法治理**：归档复核使用固定信任锚（`x509_cert`/`ca_pem_file`/`cert_subject_name`）或预置 HMAC 密钥，限制 `signature_methods`/`digest_algorithms`（默认已排除 SHA1，`verifier.py:71-82`），需要按历史时间复核过期证书时设 `verification_time`。
5. **变更控制**：任何重打包、前缀调整、格式化、节点移动、编码转换都视为新产物，重新验签后再入库；签名后文档禁止美化打印。
6. **能力边界登记**：Manifest、XPointer、外部 DTD/实体、未配置 resolver 的外部 URI、截断 HMAC 等会被显式拒绝（`processor.py:170-171`、`55-58`；`verifier.py:582-594`；`processor.py:183-184`），归档迁移前应盘点这些特性。

---

## 8. 依据与复现

- 实现索引：
  - 布局枚举：`signxml/algorithms.py:12-37`；公开别名：`signxml/__init__.py:14`。
  - 签名构造三分支：`signxml/signer.py:419-469`；返回值选择：`signxml/signer.py:351`；Transform 生成：`signxml/signer.py:471-491`；Reference/摘要构建：`signxml/signer.py:493-533`；SignatureProperties：`signxml/signer.py:535-550`。
  - 验签主流程：`signxml/verifier.py:417-720`；Reference 校验：`signxml/verifier.py:722-767`；变换执行：`signxml/verifier.py:272-331`；Signature 定位：`signxml/verifier.py:149-153`；配置与结果：`signxml/verifier.py:39-141`。
  - 引用解析：`signxml/processor.py:164-188`；C14N：`signxml/processor.py:131-162`；复制语义：`signxml/processor.py:64-74`；Id 属性顺序：`signxml/processor.py:106`。
  - 摘除签名节点：`signxml/util/__init__.py:304-335`。
  - XAdES 继承：`signxml/xades/xades.py:102-153、318、428-455`。
- 测试依据（`test/test.py`）：三布局矩阵 `500-613`；placeholder/reset `105-110`；Manifest 拒绝 `173-189、2076-2083`；变换顺序 `244-271`；引用隔离与嵌套 Signature `288-311`；同文档注释与 detached 合包 `313-333`；SignatureProperties detached 合包 `1454-1483`；子树 C14N 命名空间 `1502-1531`；默认双 Transform `1543-1558`；负面互操作样例 `1047-1062`。
- 真实样例：`test/example2.xml`（enveloped placeholder 深层落点）、`test/interop/enveloping-rsa-x509chain.xml`、`test/interop-modern/phaos-xmldsig-three.modern/signature-rsa-enveloped.xml`、`signature-ecdsa-enveloping.xml`、`signature-rsa-detached.xml`、`test/xades/xades-with-enveloped-manifest.xml`。
- 本次核对运行：使用仓库配套环境（lxml 6.2.1 / cryptography）以仓库代码生成三种 HMAC 布局并验证、复现 §6.3 命名空间矩阵；以下聚焦测试在 `/tmp/le-venv`（pytest 9.2.0）下 **8 passed**：
  `test_signing_same_document_comments`、`test_signature_properties_with_detached_method`、`test_signature_properties_with_detached_method_re_enveloping`、`test_reference_transform_isolation`、`test_transform_order_and_xml_parsing`、`test_subtree_c14n_namespaces`、`test_include_c14n_transform_element_by_default`、`test_xmlns_insulation_of_reference_c14n`。
