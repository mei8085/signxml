# 签章归档携带多张候选证书时的签署者证书链

本文基于当前工作区实现（SignXML v5.4.0，分支 `task/856`）梳理：当一份 XML 签名/签章归档的 `X509Data` 中携带多张候选证书时，
验证器究竟如何选出"实际签署者"，以及审计结论应当锁定在哪个证据上。

核心结论只有一句：**唯一能证明"谁签了这份 SignedInfo"的证据是验签成功后返回的 `VerifyResult.signature_key`；
证书链验证只负责判断"这张证书是否被信任"，它不负责选出签署者，`X509Data` 中的第一张证书也不等于签署者证书。**

---

## 0. 结论摘要（给归档/审计系统）

1. **锁定实际公钥**：以 `VerifyResult.signature_key`（PEM 编码的 SubjectPublicKeyInfo）作为"实际使用的签署者公钥"。
   多候选证书场景中，用它去和归档的候选证书做 SPKI 比对；不要用 `X509Data` 的第一张证书、也不要只用 subject 文本作为签署者身份。
2. **锁定证书身份**：如果审计还需要区分"同一公钥的不同证书"（例如续签证书），必须依赖
   - XAdES 的 `SigningCertificateV2/CertDigest`（索引 0），或
   - 通过 `verify(x509_cert=...)` 外部固定证书（trust anchor 即该证书本身），或
   - 对候选证书逐张做 SPKI + subject/serial + 摘要的比对。
   纯 XMLDSig 的 `X509Data` **不在签名范围内**，可以被任意替换而不破坏签名。
3. **不要相信 `X509IssuerSerial` / `X509Digest` 作为一致性校验**：在纯 XMLDSig 路径中它们只是传给 `cert_resolver`
   的查询提示，SignXML 不会核对 resolver 返回的证书是否与提示一致。
4. **只有被链验证选为 leaf 的那张证书**会接受有效期、KeyUsage、CA 约束等策略检查；其余候选证书只是"陪衬"，不会逐张检查。
5. **输入顺序有实际影响**：链验证器只尝试"第一张"和"最后一张"作为 leaf（失败后整表反转重试），没有"遍历找出与签名公钥匹配者"的逻辑。
   签署者证书最好放在 `X509Data` 首位，或使用固定证书。
6. **记录验证上下文**：`verification_time` 是调用方给定的时间断点（不是可信时间戳）；默认 CA 库是 `certifi` 的系统 CA
   （`signxml/util/__init__.py:235`）；实现不执行 CRL/OCSP 吊销检查。

---

## 1. 验证实现的地图

### 1.1 入口与候选证书的提取

`XMLVerifier.verify()`（`signxml/verifier.py:417`）在解析出 `SignedInfo` / `SignatureValue` 后，从 `KeyInfo` 中取三类键信息：

```python
x509_data = signature.find("ds:KeyInfo/ds:X509Data", namespaces=namespaces)          # verifier.py:596
key_value = signature.find("ds:KeyInfo/ds:KeyValue", namespaces=namespaces)          # verifier.py:597
der_encoded_key_value = signature.find("ds:KeyInfo/dsig11:DEREncodedKeyValue", ...)  # verifier.py:598
```

注意 `Element.find` 的语义：**这里只取第一个 `KeyInfo` 下的第一个 `X509Data`**。后续链验证的候选证书来自：

```python
certs = [cert.text for cert in self._findall(x509_data, "X509Certificate")]           # verifier.py:607
```

也就是第一个 `X509Data` 下、文档顺序的直接子元素 `X509Certificate`。**第二个及之后的 `X509Data` 在纯 XMLDSig 验证中完全不参与**。

进入 X.509 分支的条件是 `x509_data is not None or self.config.require_x509`（`verifier.py:603`）。
因此即使调用方设置 `expect_config.require_x509=False`，只要签名里带了 `X509Data`，仍会走证书链验证路径。

证书来源的优先级（`verifier.py:604-648`）：

| 优先级 | 来源 | 代码位置 | 是否做链信任验证 | 备注 |
|---|---|---|---|---|
| 1 | `verify(x509_cert=...)` 外部固定证书 | 643-648 | **否**（固定证书即信任锚） | 完全忽略签名内 `X509Data` |
| 2 | `X509Data/X509Certificate`（至少一张） | 607-629 | 是 | 只用第一个 `X509Data` |
| 3 | `X509IssuerSerial` / `X509Digest` + `cert_resolver` | 610-623 | 是（对 resolver 返回链） | 仅当第一个 `X509Data` 里没有任何 `X509Certificate` 时才调用 resolver |
| — | 以上都没有 | 624-627 | — | `InvalidInput: Expected to find an X509Certificate element...` |

### 1.2 选证书、验链、验签

1. 把候选证书文本加载成 `x509.Certificate`（`verifier.py:629`）。
2. 构造链验证器并验证：

```python
cert_verifier = self.get_cert_chain_verifier(ca_pem_file=..., ee_policy=..., ca_policy=...)  # verifier.py:631
signing_cert = cert_verifier.verify(cert_chain)                                              # verifier.py:636
```

`X509CertChainVerifier.verify()`（`signxml/util/__init__.py:294-301`）的行为是：

```python
def verify(self, cert_chain):
    try:
        return self._do_verify(cert_chain)                 # 把 cert_chain[0] 当 leaf，其余当 intermediates
    except x509.verification.VerificationError:
        try:
            return self._do_verify(list(reversed(cert_chain)))  # 失败后整表反转重试
        except x509.verification.VerificationError as e:
            raise InvalidCertificate(e)
```

`_do_verify()`（`util:289-292`）固定为 `leaf = cert_chain[0]`、`intermediates = cert_chain[1:]`，并返回
`result.chain[0]`——即密码学库实际构建出的证书路径的 leaf。**这是"签署者证书"的来源**。

3. 对返回的 `signing_cert` 再做一次有效期检查（`verifier.py:650`），可选做 CN 检查（652-656）。
4. 用 `signing_cert.public_key()` 验 `SignatureValue`（`_verify_signature_with_pubkey`，`verifier.py:155`，取键在 169-170）。
5. 验签成功后才做 `KeyValue` / `DEREncodedKeyValue` 与证书公钥的一致性检查（`_match_key_values`，`verifier.py:669`，实现 382-407）。

### 1.3 输出锚点

`VerifyResult.signature_key` 由 `_verify_reference` 写入（`verifier.py:763-766`）：

```python
signature_key = signature_key_used.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
```

在 X.509 路径中，它就是 `signing_cert.public_key()` 的 PEM。**这是审计结论应当锁定的"实际使用的签署者公钥"。**

---

## 2. 四类信息在验证中的作用对比

### 2.1 证书属性（subject / issuer / serial / 有效期 / KeyUsage / BasicConstraints / EKU / 时间）

证书属性由签发 CA 决定，攻击者也可以从同一个受信 CA 申请到一张"同名"证书。它们在验证中的作用分三类：

| 属性 | 使用方 | 具体作用 |
|---|---|---|
| subject / issuer / SKI / AKI | `cryptography` 链构建 | 把 leaf 与 intermediates、CA 库中的信任锚连成路径；路径建立后由 CA 公钥验证每张证书的签名 |
| `BasicConstraints(ca=...)` | 链构建 | 决定一张证书能否作为 CA（intermediate/trust anchor） |
| `KeyUsage(key_cert_sign/crl_sign)` | 默认 CA 策略 `webpki_defaults_ca()` | CA 证书必须允许签发证书 |
| `KeyUsage(digital_signature)` | 默认 EE 策略 | 默认策略为 `permit_all().require_present(KeyUsage, AGNOSTIC, validate_key_usage)`，要求 EE 证书存在 `KeyUsage` 且 `digital_signature=True`（`util:253-262`） |
| 有效期 | 链验证 + `_check_cert_validity` | 在 `verification_time`（未给出则当前 UTC 时间）判断 `not_valid_before/after` |
| EKU | 仅在自定义 `ee_policy` 时 | SignXML 默认 EE 策略**不要求任何 EKU**；`test/test.py` 中的 `webpki_defaults_ee()` 子类才会出现 `required EKU not found` |
| subject CN | `verify(cert_subject_name=...)` | 与 `signing_cert` 的 CN 做**精确字符串**比较，不等则 `InvalidSignature`（`verifier.py:652-656`）；CN 不存在时当前实现会抛 `IndexError`（未做兜底） |

关键点：

- 上述属性只对**链路径上的证书**做检查。`X509Data` 里多出来的、不在路径上的候选证书不会被逐张检查有效期或策略。
- `cert_subject_name` 比较的是链验证器返回的 `signing_cert`。因此如果候选证书里第一张恰好是攻击者从同一 CA 取得的同名证书，
  且签名用的正是它的私钥，`cert_subject_name` 会通过——它绑定的是"CA 签发过这个名字"，不是"你预期的那个具体证书"。
- `cert_subject_name` 的文档写着"Implies require_x509=True"（`verifier.py:494-495`），但实现里只有
  `x509_cert or cert_resolver` 会强制 `require_x509=True`（`verifier.py:548-549`）；在 KeyValue-only 签名上
  它会被静默忽略（见 §3.2）。

### 2.2 实际公钥

"实际公钥"是唯一真正参与密码学验证的量：

- **X.509 路径**：`key = signing_cert.public_key()`（`verifier.py:170`）。`KeyValue` / `DEREncodedKeyValue`
  **不参与验签**，只在验签之后做一致性比对（默认开启）。即使 `KeyValue` 里写了另一把公钥，验签仍用证书公钥；
  不一致会抛 `InvalidInput`（`verifier.py:386-407`）。
- **非 X.509 路径**（`require_x509=False` 且无 `X509Data`）：公钥直接取自 `KeyInfo` 的
  `KeyValue` / `DEREncodedKeyValue`（`verifier.py:688-698`），**没有任何信任来源**，除非调用方再用固定证书或
  自己检查 `signature_key`。
- **HMAC**：`signature_key` 是共享密钥本身。

审计意义：`X509Data` 可能列出多张证书，但真正"使用"的只有 `signing_cert.public_key()`。
多张候选证书中，只有与 `signature_key` 相同的那个（可能不止一张）"参与"了验证；其余都只是随附数据。

一致性检查的覆盖细节：

- RSA：比较 `n`、`e`（`verifier.py:815-823`）。
- ECDSA：比较曲线名与 `x`、`y`（`verifier.py:785-801`）。
- DSA：比较 `p`、`q`、`g`，**不比较 `Y`**（`verifier.py:803-813`）。因此一个 `p,q,g` 相同但 `Y` 不同的
  `DSAKeyValue` 会被判定为"与证书公钥一致"。签名本身仍用证书公钥验证，所以这不是验签绕过，但
  "两个来源的公钥不一致"这一事实不会被报告。
- 对 `DEREncodedKeyValue`：RSA/ECDSA/DSA 同样逐分量比较；ML-DSA 直接比较公钥对象（`verifier.py:827-877`）。
- `ignore_ambiguous_key_info=True` 会**跳过全部**上述检查（`verifier.py:383-384`），此后的验签仍用证书公钥，
  但归档里"两个不一致的公钥"会被静默放过。

### 2.3 证书摘要

"证书摘要"有三种完全不同的语义，不能混用：

1. **`dsig11:X509Digest`（`X509Data` 内）——纯 XMLDSig 的定位提示，不做校验。**
   `verifier.py:612-618` 只把 `X509Digest.text`（以及 issuer/serial）作为关键字传给 `cert_resolver`，
   然后信任 resolver 返回的链；不会重新计算摘要去比对。实测：放入一个伪造的 `X509Digest`，
   resolver 返回真实证书链，验证仍成功。`test/test.py:860-864` 的 interop 用例里，核对摘要的是**测试代码自己**，
   不是库。
2. **XAdES `SigningCertificateV2/CertDigest` 与 `SigningCertificate/CertDigest`——被签名且被校验。**
   `XAdESSigner.add_signing_certificate()` 为证书链中的每张证书写入摘要（`signxml/xades/xades.py:213-266`），
   这些内容位于 `SignedProperties`，而 `SignedProperties` 和 `KeyInfo` 都被加入 `SignedInfo` 的引用
   （`xades.py:191-194`）。验证时 `_verify_cert_digest()`（`xades.py:349-373`）要求：
   - 每个 `xades:CertDigest` 必须匹配某个候选证书（来自所有 `X509Data` 的 `X509Certificate`，或补入的签署者证书）；
   - **索引 0 的 `CertDigest` 必须匹配"签署者证书"**（`xades.py:368-372`）。
3. **X.509 证书自身的签名（由 CA 计算）**——链验证的一部分，与"证书摘要"无关。

XAdES 摘要的实际强度：

- 交换/替换 `X509Data` 中的同公钥证书会被发现：`KeyInfo` 被引用，内容一变，
  对应 `Reference` 的 `DigestValue` 就失配（实测报 `InvalidDigest: Digest mismatch for reference ...`）；
  同时 `CertDigest[0]` 也会失配。
- 用 `x509_cert` 固定第二张同公钥证书时，会得到 `InvalidDigest: Digest mismatch for signing certificate digest`。
- **限制**：`_find_signing_cert()`（`xades.py:338-347`）按"公钥等于 `signature_key`"在候选证书中定位签署者，
  找不到时返回 `None`。此时 `_verify_cert_digest` 会**跳过索引 0 的强绑定**（条件里的
  `and signing_cert is not None`），只剩"任一候选证书匹配某个 `CertDigest`"。
  也就是说，仅当能从候选证书中定位到验签公钥时，`CertDigest[0]` 才真正把"签署者身份"钉死。
  另外，当签名未用 `x509_cert` 固定证书、且链是通过 `cert_resolver` 解析时，XAdES 仍要求
  `X509Data` 中至少有一张 `X509Certificate`（`xades.py:349-356`）；使用固定证书时，固定证书会被补入候选集合
  （`xades.py:380-382`），因此不依赖 `X509Data`。

### 2.4 输入顺序

XMLDSig 规范（`util/__init__.py:217-231` 的注释引用）明确 `X509Data` 中证书**不隐含顺序**，
但当前实现的选 leaf 逻辑是顺序敏感的：

- leaf 候选只有两个：`cert_chain[0]`（正向）和 `cert_chain[-1]`（反转后）。
- intermediates 的排列由 `cryptography` 自行重排，顺序通常无关；真正决定成败的是"谁被当成 leaf"。
- 若正向验证**成功**（即使返回的 leaf 根本不是签名者），**不会触发反转重试**；随后验签失败直接报 `InvalidSignature`。
- 若正向验证**失败**，才反转整表重试；两次都失败才抛 `InvalidCertificate`。

因此存在"策略越宽松、越容易失败"的非单调现象（实测）：

| `X509Data` 顺序 | 默认 EE 策略（要求 `digitalSignature`） | `ee_policy=permit_all()` |
|---|---|---|
| `[Signer, Inter]` | OK | OK |
| `[Inter, Signer]` | OK（正向 leaf=Inter 因 KeyUsage 失败 → 反转 leaf=Signer 成功） | **InvalidSignature**（正向 leaf=Inter 链验证成功，返回 Inter，不再反转） |
| `[Root, Inter, Signer]` | OK（正向 leaf=Root 失败 → 反转 leaf=Signer 成功） | **InvalidSignature**（正向 leaf=Root 成功，返回 Root） |
| `[Root, Signer, Inter]` | InvalidCertificate（两个方向的 leaf 都不是签名者） | InvalidSignature |

结论：**签署者证书位于首/末之外时，可能整份有效签名都无法验证**；而 `permit_all` 这类宽松策略会让
"中间 CA 被误选为 leaf"的情况更容易发生。归档系统应保证签署者证书在首位，或改用固定证书。

另外，签名侧（`signer.py`）只在 `ExternalSigningKey` 分支核对 `cert[0]` 的公钥与签名密钥是否一致
（`signer.py:244-251`）；使用本地私钥签名时**不会**检查 `cert[0]` 是否对应私钥。也就是说，
"证书链"与"实际签名密钥"的一致性完全由验证端负责发现。

### 2.5 对比表

| 要素 | 由谁提供、可否被替换 | 在验证中的作用 | 是否受签名保护 | 能否单独锁定签署者 |
|---|---|---|---|---|
| 证书属性（subject/issuer/serial/有效期/KeyUsage/BC/EKU） | 由 CA 签发；攻击者可从同一 CA 获取同名证书 | 链构建、策略与有效期检查、`cert_subject_name` | 纯 XMLDSig：`X509Data` 不在引用范围内，可替换；XAdES：`KeyInfo` 被引用，改动会被发现 | 否（属性可被合法地"同名化"） |
| 实际公钥 | 来自 `signing_cert.public_key()`（X.509 路径）或 `KeyInfo`（非 X.509 路径） | **唯一参与 `SignatureValue` 验证的量**；输出为 `signature_key` | 由 `SignatureValue` 隐式绑定 | 是（`signature_key` 可唯一标识公钥，但不能区分同公钥的不同证书） |
| 证书摘要 | 纯 XMLDSig：`X509Digest` 提示，不校验；XAdES：`CertDigest`，校验 | 纯 XMLDSig：仅用于 resolver 查询；XAdES：把公钥钉到具体证书身份 | XAdES 摘要受签名保护；纯 XMLDSig 不受 | XAdES：是（索引 0）；纯 XMLDSig：否 |
| 输入顺序 | XML 文档顺序，可被任意调整 | 决定 leaf 候选（首/末）与是否反转重试 | 纯 XMLDSig 不受；XAdES 改动会破坏 `KeyInfo` 引用摘要 | 否（是可靠性因素，不是身份因素） |

---

## 3. 多证书不一致时哪些错误能被发现

### 3.1 能被发现的错误

| 不一致形态 | 触发的错误 | 代码位置 |
|---|---|---|
| 候选链无法连到信任锚、或违反 CA/EE 策略 | `InvalidCertificate`（`candidates exhausted` 等） | `util:294-301`；`verifier.py:636-641` |
| 被选为 leaf 的证书公钥不是签名密钥 | `InvalidSignature: Signature verification failed` | `verifier.py:658-667` |
| `KeyValue` 与证书公钥不同（RSA/ECDSA/DSA 域参数） | `InvalidInput: Both X509Data and KeyValue found and they represent different public keys` | `verifier.py:386-407` |
| `DEREncodedKeyValue` 与证书公钥不同 | `InvalidInput: ... DEREncodedKeyValue ... different public keys` | `verifier.py:396-407` |
| `cert_subject_name` 与 leaf 的 CN 不同 | `InvalidSignature: Certificate subject common name mismatch` | `verifier.py:652-656` |
| 签署者证书在给定 `verification_time` 过期/未生效（且诊断轮次命中） | `InvalidCertificate: ... certificate has expired / is not yet valid ... at index N` | `verifier.py:637-641`，`util:358-380` |
| XAdES `CertDigest` 不匹配候选证书 | `InvalidDigest: Digest mismatch for certificate digest` | `xades.py:365-366` |
| XAdES 索引 0 摘要不匹配签署者证书 | `InvalidDigest: Digest mismatch for signing certificate digest` | `xades.py:368-373` |
| XAdES 中 `KeyInfo` / `SignedProperties` 被改动 | `InvalidDigest: Digest mismatch for reference N` | `verifier.py:750-751` |
| XAdES 索引 0/1 证书被换（含同公钥证书） | 同上，`KeyInfo` 引用摘要先失败 | 实测 |
| 缺少 `X509Certificate` 且无 resolver | `InvalidInput` | `verifier.py:624-627` |

实测示例（同一 CA 下 `Attacker` 与 `Victim` 两张证书）：

- 攻击者私钥签名、`X509Data=[Attacker, Inter CA, Victim]`：**验证成功**，`signature_key` 指向 Attacker。
  也就是说，"X509Data 里有 Victim 证书"这一事实**不能**证明 Victim 签署了文档。审计必须看 `signature_key`。
- Victim 私钥签名、`X509Data=[Attacker, Inter CA, Victim]`：`InvalidSignature`（leaf=Attacker，公钥不匹配）。
- 同公钥的续签证书被换到首位（纯 XMLDSig）：**验证成功**，`signature_key` 仍相同；只有
  `cert_subject_name` 或 XAdES 摘要才能区分"签名者到底是 Signer 还是 Signer Renewed"。

### 3.2 发现不了 / 不会被报告的盲区

1. **`X509IssuerSerial` / `X509Digest` 与 resolver 返回值不一致**：不核对。伪造提示 + 真实链 → 通过。
2. **`DSAKeyValue` 的 `Y` 与证书公钥不一致**：一致性检查只看 `p,q,g`，会判定为一致。
3. **第二个及之后的 `X509Data`**：纯 XMLDSig 完全忽略（第一张不相关的证书在首位会让验证失败，第一张正常、第二张乱放则通过；
   第二张里放一张无关证书也通过）。审计若扫描"所有 X509Data 里的证书"，得到的候选集合比实际参与验证的集合更大。
4. **随附但不参与链的证书**：不检查有效期/策略。实测 `[Signer, Inter, Expired-Unrelated]` 在过期时间点仍通过。
5. **无效期诊断的可得性依赖顺序**：`verifier.py:637-641` 只在**最后一次尝试**的异常文本中包含
   `"valid at validation time"` 时才逐张检查并报告具体过期证书；否则你只会拿到 `InvalidCertificate: ... KeyUsage ...`
   或 `InvalidSignature`。实测：
   - `[Expired(Signer), Inter]` + `permit_all`：反转后 leaf=Inter 成功，验签失败 → 报 `InvalidSignature`，丢掉"证书过期"原因；
   - `[Expired, Inter]` + 默认策略：最后异常来自反转方向的 KeyUsage，报的是 Inter 的 KeyUsage，而不是过期证书；
   - `[Inter, Expired]` + 默认策略：最后异常恰好是过期 → 能报 `index 1 ... certificate has expired`。
6. **`cert_subject_name` 被静默忽略**：KeyValue-only（无 `X509Data`）且 `require_x509=False` 时，
   传入错误的 `cert_subject_name` 依然验证成功。
7. **缺少 CN 的证书 + `cert_subject_name`**：`subject.get_attributes_for_oid(...)[0]` 抛 `IndexError`，
   不是干净的验证失败。
8. **`ignore_ambiguous_key_info=True`**：`KeyValue`/`DEREncodedKeyValue` 与证书公钥不一致被静默放过。
9. **信任边界本身**：默认 CA 库是操作系统/`certifi` 的公共 CA（`util:235`），默认 EE 策略不要求 EKU。
   任何能取得公共 CA 证书（且 `KeyUsage.digitalSignature` 为真）的人都能产生"链验证通过"的签名；
   `x509_cert` / `cert_subject_name` / XAdES 策略才是应用层的身份绑定手段。
10. **`X509Data` 不在纯 XMLDSig 的签名范围内**：攻击者可以在不破坏签名的情况下整段替换/追加候选证书。
    上文的"同公钥证书替换"正是利用这一点；验签会通过，`signature_key` 也不变，只有摘要类证据能发现身份变化。
11. **固定证书模式不做链验证**：`verify(x509_cert=self_signed)` 会通过（实测），因为该证书被直接当作信任锚；
    这既是有意设计，也意味着"链验证通过"在固定模式下不成立。
12. **XAdES 的"签署者证书定位"依赖公钥匹配**：候选证书中找不到与 `signature_key` 相同的公钥时，
    `CertDigest[0]` 的强绑定被跳过（`xades.py:368-372` 的 `signing_cert is not None` 条件）。

### 3.3 实测场景速查表

环境：Python 3.12、`cryptography` 51.0.1、`lxml` 6.2.1（`cryptography` 的报错文本和路径构建细节可能随版本变化，
但 SignXML 的选择逻辑不变）。

| 场景 | 结果 |
|---|---|
| `[Signer, Inter, Root]`，默认策略 | OK，`signature_key`=Signer |
| `[Root, Inter, Signer]`，默认策略 | OK（反转重试救回） |
| `[Root, Inter, Signer]`，`permit_all` | InvalidSignature（正向 leaf=Root 成功，不反转） |
| `[Root, Signer, Inter]`，默认策略 | InvalidCertificate（两个方向 leaf 都不是签名者） |
| 同公钥续签证书被换到首位（纯 XMLDSig） | OK；`signature_key` 不变；`cert_subject_name="Signer"` 会失败 |
| 同公钥续签证书被换到首位（XAdES） | InvalidDigest（`KeyInfo` 引用摘要失配） |
| `KeyValue` 换成另一把 RSA 公钥 | InvalidInput；`ignore_ambiguous_key_info=True` 则通过 |
| `DSAKeyValue` 仅 `Y` 不同 | 一致性检查返回 True（未发现） |
| 伪造 `X509Digest` + resolver 返回真实链 | OK（提示未被核对） |
| 固定 `x509_cert` + 垃圾 `X509Data`（关闭 schema 校验） | OK（`X509Data` 完全忽略） |
| 固定自签名证书 | OK（不做链验证） |
| 第二个 `X509Data` 放无关证书 | OK（纯 XMLDSig 只读第一个） |
| KeyValue-only + 错误 `cert_subject_name` + `require_x509=False` | OK（CN 检查被忽略） |

---

## 4. 证书链验证与签名验证的边界

### 4.1 各自回答的问题

| 环节 | 代码 | 回答的问题 | 输入 | 输出 | 不回答的问题 |
|---|---|---|---|---|---|
| 证书链验证 | `X509CertChainVerifier`（`util:217-301`） | "这条路径在该信任库、该时间点、该策略下是否有效？" | 候选证书列表 + CA 库 + `verification_time` + EE/CA 策略 | 路径 leaf（`result.chain[0]`） | 这张证书是否**就是**签署者；SignedInfo 是否被它签名；`X509Data` 中的提示是否真实 |
| 签名验证 | `_verify_signature_with_pubkey`（`verifier.py:155-232`） | "`signing_cert` 的公钥能否验证 `SignatureValue` 对 `SignedInfo` 的签名？" | `signing_cert`、规范化后的 `SignedInfo`、`SignatureValue`、算法 | 已验证的 `SignedInfo` 字节 + 公钥（→ `signature_key`） | 这把公钥是否受信任；证书身份是谁 |
| 参考摘要验证 | `_verify_reference`（`verifier.py:722-767`） | "引用目标的字节是否与 `DigestValue` 一致？" | 引用、变换、`DigestValue` | 被签名的数据 | 证书/公钥的身份 |
| KeyInfo 一致性 | `_match_key_values`（`verifier.py:382-407`） | "`KeyValue`/`DEREncodedKeyValue` 与证书公钥是否一致？" | `KeyInfo` 键材料、`signing_cert` | 或不一致时报 `InvalidInput` | 是否受信任；不影响实际验签用键 |
| 证书摘要绑定 | `_verify_cert_digest`（`xades.py:349-373`） | "XAdES 承诺的证书摘要是否对应候选/签署者证书？" | `CertDigest`、候选证书、`signing_cert` | 或不一致时报 `InvalidDigest` | 证书是否受信任（那是链验证的事） |

### 4.2 依赖与时序

```
X509Data 候选证书 ──▶ 链验证 ──▶ signing_cert (leaf)
                                   │
                                   ├─▶ 有效期 / CN 检查
                                   │
                                   └─▶ 公钥 ──▶ 验 SignatureValue ──▶ signature_key（审计锚点）
                                                       │
                                                       ├─▶ KeyValue/DEREncodedKeyValue 一致性（可选）
                                                       └─▶ 引用摘要验证 ──▶ XAdES CertDigest（可选）
```

- 链验证先于签名验证；**链验证的成功不代表签名来自该 leaf**，这一点只能由签名验证补上。
- 签名验证先于 `KeyValue` 一致性检查；后者即使失败也不改变"实际用哪把公钥验签"的事实。
- XAdES 的摘要校验发生在 `super().verify()` 成功之后（`xades.py:455-470`），
  因此它建立在"签名已经绑定 `KeyInfo` 引用"的前提上。

### 4.3 边界陷阱清单

1. **leaf 选择不是"找签名者"**：`_do_verify` 只看首/末两张；中间位置的签名者证书可能永远不会被尝试。
2. **宽松策略会使反向重试失效**：正向尝试只要"链能建出来"就返回，哪怕 leaf 是中间 CA；随后验签失败，不会回退。
3. **固定证书模式绕过链验证**：`x509_cert` 直接成为信任锚；适合"证书由带外渠道预共享"的归档，但必须自己保证来源可信。
4. **`X509Data` 与签名范围**：纯 XMLDSig 默认不引用 `KeyInfo`，候选证书集合可被替换而不破坏签名；XAdES 引用 `KeyInfo`，
   替换会被引用摘要发现。
5. **`X509Digest`/`X509IssuerSerial` 是查询提示，不是断言**：不能作为归档一致性校验。
6. **链验证不做吊销检查**：没有 CRL/OCSP 处理（代码中无相关逻辑）；有效期是唯一的时间维度。
7. **默认信任面很宽**：无 `ca_pem_file` 时使用 `certifi` 系统 CA，默认 EE 策略不要求 EKU；
   "链验证通过"≠"身份可接受"。
8. **诊断信息不稳定**：过期/未生效证书的定位信息取决于最后一次尝试方向与策略；同一份归档换顺序可能从
   `InvalidCertificate` 变成 `InvalidSignature`。

---

## 5. 归档/审计落地建议

1. **先验签，再审计**：调用 `XMLVerifier().verify(...)`（或 `XAdESVerifier`），只信任返回对象中的
   `signed_data` / `signed_xml` 与 `signature_key`；不要从未经签名的 `KeyInfo` 里读"签署者"。
2. **用 `signature_key` 锁定公钥**：把 `signature_key` 与归档中每张候选证书的
   `public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)` 比对，记录所有匹配的候选证书。
   若匹配到多张（同公钥续签），`signature_key` 本身不足以确定证书身份。
3. **确定证书身份时使用"受签名保护的证据"**：
   - 优先 XAdES：检查 `SigningCertificateV2/CertDigest` 索引 0 与所选证书的 `fingerprint`；
     并确认 `KeyInfo` 引用摘要有效。
   - 或使用 `verify(x509_cert=<归档时固定的证书>)`：此时链验证被跳过，但证书即信任锚，审计结论直接绑定该证书。
   - 仅当以上都不可用时，才退化为 subject/issuer/serial + SPKI 摘要的人工比对，并明确标注其局限。
4. **不要把 `X509Data` 第一张当作签署者**：它只是 leaf 候选之一，且可能来自 resolver 或固定证书路径。
5. **保证签名者证书在首位**（如果无法固定证书）：否则可能因 leaf 选择失败而整份归档无法验证；
   不要依赖"链验证会自动找到正确的 leaf"。
6. **保持默认 `ignore_ambiguous_key_info=False`**，并让归档记录 `KeyValue`/`DEREncodedKeyValue` 与证书公钥的一致性结果；
   DSA 场景下不要依赖该检查的 `Y` 部分。
7. **记录验证上下文**：`verification_time`、`ca_pem_file`（或"使用默认 `certifi` CA 库"）、EE/CA 策略；
   这些共同决定"链验证通过"的含义。
8. **把 `X509Digest`/`X509IssuerSerial` 视为不可信提示**；需要证书绑定时，自行计算并比对摘要。
9. **对多 `X509Data` 文档提高警惕**：纯 XMLDSig 只验证第一个 `X509Data` 的证书，
   但部分审计工具会扫描全部；归档时应规范化结构，避免"验证用集合"与"审计用集合"不一致。
10. **对诊断信息做兜底**：捕获 `InvalidCertificate` 时，自行遍历 `cert_chain` 调用 `_check_cert_validity`（或等价逻辑）
    定位过期证书，不要依赖异常文本是否包含特定措辞。

---

## 附录 A：关键代码位置索引

| 主题 | 位置 |
|---|---|
| `verify()` 入口 | `signxml/verifier.py:417-720` |
| `X509Data` / `KeyValue` / `DEREncodedKeyValue` 的查找 | `signxml/verifier.py:596-598` |
| 进入 X.509 分支的条件 | `signxml/verifier.py:603` |
| 候选证书提取（仅第一个 `X509Data`） | `signxml/verifier.py:607` |
| issuer/serial/digest + resolver | `signxml/verifier.py:610-627` |
| 链验证调用与 leaf 返回 | `signxml/verifier.py:631-642` |
| 过期诊断兜底 | `signxml/verifier.py:637-641` |
| 固定证书路径 | `signxml/verifier.py:643-648` |
| 有效期 / CN 检查 | `signxml/verifier.py:650-656` |
| 验签入口与取键 | `signxml/verifier.py:155-232`（取证书公钥在 169-170） |
| `KeyValue` 一致性检查 | `signxml/verifier.py:382-407`，781-825 |
| `DEREncodedKeyValue` 一致性检查 | `signxml/verifier.py:827-877` |
| `signature_key` 输出 | `signxml/verifier.py:763-766` |
| 链验证器（首/末 leaf、反转重试） | `signxml/util/__init__.py:217-301`（`_do_verify` 289-292，`verify` 294-301） |
| 默认 EE / CA 策略 | `signxml/util/__init__.py:253-265` |
| 默认 CA 库（`certifi`） | `signxml/util/__init__.py:235` |
| 签名侧证书链输入与顺序 | `signxml/signer.py:353-375`，387-409 |
| 外部签名密钥与 `cert[0]` 一致性 | `signxml/signer.py:239-251` |
| XAdES 证书摘要生成 | `signxml/xades/xades.py:213-266` |
| XAdES `KeyInfo` / `SignedProperties` 引用 | `signxml/xades/xades.py:191-194` |
| XAdES 签署者证书定位 | `signxml/xades/xades.py:338-347` |
| XAdES 摘要校验 | `signxml/xades/xades.py:349-394` |

## 附录 B：实测环境

- SignXML：本工作区 v5.4.0（`task/856`）
- Python 3.12
- `cryptography` 51.0.1（链构建、错误文本、策略行为由该库实现；版本 < 45 不支持
  `x509.verification.ExtensionPolicy`，SignXML 的 `pyproject.toml` 要求 `cryptography >= 45`）
- `lxml` 6.2.1

实测使用自建三级 CA（Root → Inter → Signer），以及同 CA 下的第二张证书（"Attacker"/"Other"）
和同公钥的"续签"证书，覆盖默认策略与 `permit_all()` 两种 EE 策略。
