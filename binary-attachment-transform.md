# 二进制附件的 Base64 变换：从文本节点到摘要的字节之旅

本文追踪 SignXML 中 `http://www.w3.org/2000/09/xmldsig#base64` 变换的完整数据流：
XML 文本节点 → 拼接 → Base64 解码 → 八位字节流 → （可选的后续变换）→ 摘要比对。
重点回答一个问题：**节点分割、空白和变换顺序在什么时候会改变被签名认证的字节，什么时候不会。**

## 1. 变换在验证管线中的位置

Base64 变换只在验证端实现；`XMLSigner` 永远不会生成它（签名端只写 enveloped 和
c14n 两种 Transform，见 `signxml/signer.py:471-491`）。它是一个互操作特性，用于验证
外部签名者（如 xmlsec）产生的签名——测试固件 `test/base64-detached.xml` 和
`test/base64-subtree.xml` 就是由 xmlsec 1.3.12 签出的。

验证端的完整顺序（`signxml/verifier.py`）：

```
verify()
  └─ _verify_reference()                     verifier.py:722
       ├─ _resolve_reference()               processor.py:164   URI → payload（Element 或 bytes）
       ├─ 同文档引用先剥离注释                 verifier.py:739-741（XMLDSig 4.4.3.3）
       ├─ _apply_transforms()                verifier.py:272    按 Transforms 顺序逐一应用
       │    └─ base64 变换分支                verifier.py:285-291
       ├─ _get_digest(payload_c14n, alg)     processor.py:108   对最终字节求哈希
       └─ 与 b64decode(DigestValue.text) 比较 verifier.py:750
```

关键的不对称：被引用的 **payload** 经 `itertext()` 拼接所有后代文本节点，而
`DigestValue` 和 `SignatureValue` 本身只读 `.text`（`verifier.py:595, 750`）——
如果摘要值被意外分割到子元素里，验证会失败，而不是被宽容地拼回去。

## 2. Base64 变换分支逐步分解

`verifier.py:285-291`：

```python
if algorithm == "http://www.w3.org/2000/09/xmldsig#base64":
    if isinstance(payload, etree._Element):
        # XMLDSig 6.6.2: concatenate text nodes in document order before decoding.
        payload = "".join(cast(Iterable[str], payload.itertext()))
    payload = b64decode(payload or b"")
    signature_index = None
    continue
```

三个连续步骤，每一步都有自己的"哪些差异被认证"语义：

### 2.1 文本收集：`itertext()` 按文档顺序拼接

- 拼接范围是**引用子树内**的所有文本节点（元素的 `.text` 和各子节点的 `.tail`），
  按文档顺序。子树之外的 tail（如 `<data>…</data>outside` 中的 `outside`）不参与。
- lxml 的 `itertext()` **跳过注释和处理指令**——它们的文本不产生输出
  （已实测确认）。因此 `SGVs<!--comment--><?pi x?>bG8=` 与 `SGVsbG8=` 解码结果相同。
- 子元素边界被抹平：`<data>SGVs<part>bG8=</part></data>`、
  `<data>S<part>G<inner>Vs</inner>b</part>G8=</data>` 与扁平文本
  `<data>SGVsbG8=</data>` 全部解码为相同的 `b"Hello"`
  （见 `test_base64_transform_xml_text_nodes`，`test/test.py:355`）。

**结论：XML 的节点组织结构（元素嵌套、文本节点分割位置、CDATA 边界、字符引用
写法）完全不被认证。** 只有拼接后的字符序列进入下一步。攻击者在这些维度上
重排文档不会改变摘要，但同样也无法借此改变解码出的附件内容——这是该变换的
设计意图（XMLDSig 6.6.2）。

### 2.2 解码：`b64decode` 的非严格模式

`verifier.py:289` 调用的是不带 `validate=True` 的 `base64.b64decode`，它会
**静默丢弃所有不在 Base64 字母表中的字符**：

- 换行、缩进等排版空白被忽略——`b"SGVsbG8="` 与 `b"SGVs\nbG8="` 解码相同
  （`test_base64_transform_octet_stream`，`test/test.py:336`）。
- 推而广之，**任何非字母表字符**（包括垃圾字符）都不影响解码结果，因此也不被
  摘要认证。被认证的字节是"过滤到字母表后再解码"的结果，不是原始文本。

对比：ML-DSA 的 `SignatureContext` 走的是严格路径——先 `itertext()` 拼接、
去除 XML base64Binary 允许的空白，再 `b64decode(..., validate=True)`
（`verifier.py:244-245`）。两处对"异常字符"的容忍度刻意不同。

### 2.3 后续变换：八位字节重新变成 XML

Base64 变换把 payload 变成 `bytes` 后，变换循环继续。若后面还有 c14n 或
enveloped 变换，会触发 XMLDSig 4.4.3.2 规则（`verifier.py:298-303`）：

```python
# XMLDSig 4.4.3.2: XML transforms parse octet streams before processing.
if isinstance(payload, (str, bytes)):
    payload = self._fromstring(payload)
```

即**解码出的字节会被当作 XML 重新解析**。这有两个后果：

- 如果解码出的二进制附件不是合法 XML（典型的附件场景），而 Transforms 里在
  base64 之后又列了 XML 变换，验证会以解析错误失败——不是摘要不匹配。
- 如果解码结果确实是 XML（如 `test_octet_stream_canonicalization` 中
  base64 编码的 `<data b="2" a="1">hello</data>`），则后续 c14n 按正常规则
  处理它，此时解码内容里的空白、属性顺序等重新变得重要。

若 base64 是最后一个变换，解码字节直接进入摘要，`signed_data` 就是原始附件
字节（此时 `signed_xml` 为 `None`，因为无法解析为 XML）。

## 3. 节点分割与注释：何时改变已认证内容

| 事件 | 是否改变进入摘要的字节 | 原因 |
|---|---|---|
| 文本被拆进子元素（`<part>` 等） | 否 | `itertext()` 抹平元素边界 |
| 文本被注释/PI 分割 | 否 | `itertext()` 跳过注释和 PI |
| 同文档引用中的注释内容 | 否 | 变换前已剥离（`verifier.py:739-741`），且反正不参与拼接 |
| CDATA 区段边界、字符引用写法 | 否 | 解析后文本相同 |
| 引用子树外的 tail 文本 | 否 | 不在 `itertext()` 范围内 |
| 子元素内文本的**内容**变化 | **是** | 拼接结果改变，解码字节改变（`SGVs<part>bG8h</part>` → InvalidDigest） |
| base64 文本中的空白/非字母表字符 | 否 | 非严格 `b64decode` 丢弃 |
| base64 字母表内字符的变化 | **是** | 解码字节改变 → InvalidDigest |

注释剥离还有一个间接效应：对同文档引用，`etree.strip_tags(payload, etree.Comment)`
（`verifier.py:741`）会把注释两侧的文本合并（`before<!--c-->after` → `beforeafter`，
见 `test_signing_same_document_comments`）。对 base64 变换而言这不改变结果
（注释文本本就不参与拼接），但如果同一引用在 base64 变换**之前**还列了 c14n
变换，合并后的文本会进入 c14n 输出，从而改变中间字节流——变换顺序决定
注释以哪种身份影响摘要。

## 4. 变换顺序与异常路径

`_apply_transforms` 严格按 `Transforms` 元素中声明的顺序应用（`verifier.py:283`），
顺序本身就是被认证语义的一部分：

1. **base64 在前、XML 变换在后**：解码字节被重新解析为 XML（4.4.3.2）。
   附件不是 XML 时验证失败。
2. **XML 变换在前、base64 在后**：c14n 先把子树序列化为字节，再对这些字节做
   base64 解码——通常不是想要的结果，且 c14n 输出几乎必然不是合法 base64
   语义上的附件编码。
3. **enveloped 变换产生空节点集**：`payload = None`（`verifier.py:307`），
   后续 base64 变换得到 `b64decode(b"")` 即空字节；若就此结束，摘要对象是
   空字节串（`verifier.py:326-327`）。
4. **未知变换算法**：既不是 base64、enveloped，也不是已知 c14n 方法 →
   `InvalidInput("Unsupported transform algorithm")`（`verifier.py:296`）。
5. **没有 Transforms 元素**：`transforms = []`，payload 保持 Element，
   最后套用 `default_reference_c14n_method`（默认 Canonical XML 1.1，
   `verifier.py:328-331` 与 `SignatureConfiguration.default_reference_c14n_method`）。
6. **Manifest 拒绝**：解析引用数据或变换中间结果时若发现 `ds:Manifest`，
   一律 `InvalidInput`（`verifier.py:301, 333-335`），防止间接引用链。
7. **signature_index 跟踪**：base64 变换将 `signature_index` 重置为 `None`
   （`verifier.py:290`），因为 payload 已不再是 XML 树，enveloped 变换所需的
   "当前签名节点在新树中的位置"跟踪随之失效；而 c14n 变换前后的重新解析靠
   该索引保持签名节点身份（`verifier.py:314-324`）。

## 5. 摘要与返回值

- 最终字节（无论来自解码还是 c14n）交给 `_get_digest`（`processor.py:108`）
  求哈希，与 `b64decode(DigestValue.text)` 逐字节比较，不等即 `InvalidDigest`
  （`verifier.py:750-751`）。
- `VerifyResult.signed_data` 保存的正是这组进入摘要的字节；`signed_xml` 仅在
  字节能重新解析为 XML 时非空（`verifier.py:756-759`）。对二进制附件而言
  `signed_xml` 为 `None`，应用层必须只信任 `signed_data`——这是
  "see what is signed" 原则在附件场景下的具体形态：被认证的是解码后的八位
  字节，而不是 XML 中那段 base64 文本的任何特定排版。

## 6. 要点总结

1. 被摘要认证的是 **`itertext()` 拼接 → 非严格 base64 解码** 后的字节；
   XML 层面的节点分割、注释、CDATA、字符引用、base64 排版空白全部不被认证。
2. 非严格解码意味着非字母表字符可自由注入而不影响验证——认证边界画在
   "字母表字符序列"上，不在原始文本上。
3. base64 变换之后若还有 XML 变换，解码字节会被重新解析，附件必须是合法
   XML，否则验证以解析错误而非摘要不匹配告终。
4. 变换按声明顺序应用，顺序错误（如 c14n 先于 base64）改变或破坏认证语义；
   未知算法和 Manifest 一律拒绝。
