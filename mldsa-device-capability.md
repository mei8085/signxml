# ML-DSA 设备能力与匹配诊断：XML 方法标识 × 密钥类型 × 后端能力

> 适用代码基线：SignXML `v5.4.0`（分支 `task/859`，提交 `2786396`）中的 ML-DSA 集成。
> 证据采集日期：2026-12-06。文中所有异常消息、行号与尺寸均来自对本仓库实现的阅读和实际运行取证；复现命令见[第 7 节](#7-复现与部署自检)。

## 1. 核心结论

部署 ML-DSA（FIPS 204）XML 签章时，有三组**必须逐参数集对齐**的标识：

1. **XML 方法标识**：`ds:SignedInfo/ds:SignatureMethod/@Algorithm` 中的三个 URI 片段 `ml-dsa-44` / `ml-dsa-65` / `ml-dsa-87`（命名空间 `http://www.w3.org/2026/08/xmldsig-more#`）；
2. **密钥类型**：`cryptography` 中与之严格对应的三组密钥类 `MLDSA44PrivateKey/MLDSA44PublicKey`、`MLDSA65*`、`MLDSA87*`（PEM/DER、X.509 证书、`dsig11:DEREncodedKeyValue`、`ExternalSigningKey` 包装对象都必须落到同一参数集）；
3. **后端能力**：运行环境的 `cryptography` 必须能导入 `cryptography.hazmat.primitives.asymmetric.mldsa`（代码按 **cryptography ≥ 47** 设计），且其链接的 OpenSSL 后端确实编入了 ML-DSA；使用 ML-DSA X.509 证书还需要 **cryptography ≥ 49** 的算法 OID。

SignXML 的实现把三者的不匹配**在调用密码学验签之前**分层拦截，并抛出语义明确的异常：

| 诊断类别 | 异常类型 | 典型精确消息（实测原文） | 抛出位置 | 是否执行了 `key.verify` |
|---|---|---|---|---|
| **A. 后端缺能力** | `InvalidInput`（根因可能是 `ImportError`/`UnsupportedAlgorithm`） | `ML-DSA requires cryptography 47 or later with an ML-DSA-capable backend` | `signxml/_mldsa.py:41`（经 `signer.py:120`、`verifier.py:249→581`） | 否 |
| **B. 密钥类型/方法标识不符** | `InvalidInput` | `Signature method ML_DSA_44 requires a matching ML-DSA private key` 等（见下文第 4 节“证据 B”） | `signxml/signer.py:273/275`、`signxml/verifier.py:177`、`signxml/verifier.py:415`、`signxml/external.py:124` | 否 |
| **C. 正确匹配** | 无异常，返回 `VerifyResult` | 三个参数集签名/验签全部通过，xmlsec 向量一致 | `signxml/signer.py:314-315`、`signxml/verifier.py:178-182` | 是（且通过） |
| 附：真正的密码学不一致 | `InvalidSignature` | `ML-DSA signature mismatch` / `Signature verification failed: ML-DSA signature mismatch` | `signxml/verifier.py:181`（X.509 路径在 `verifier.py:667` 再包装） | 是（且失败） |

**关键排障原则**：类别 A、B 都是“配置/接线/能力”错误，发生在密码学运算之前，绝不能被上层统一 `except InvalidSignature` 笼统归类为“验签失败”。只有类别 C 之下仍然出现的 `InvalidSignature`（或 `InvalidDigest`）才表示签名值、被签内容、上下文或信任链层面的真实不一致。异常类型本身就是诊断证据：`InvalidInput` 是 `ValueError` 子类（`signxml/exceptions.py:30-31`），`InvalidSignature` 同时继承 `cryptography.exceptions.InvalidSignature`（`signxml/exceptions.py:12-15`）。

---

## 2. 三方匹配模型：三组参数集映射

`signxml/algorithms.py:111-113` 定义三个 XML 方法枚举成员；`signxml/_mldsa.py:24-33` 用两张字典把它们绑定到三组密钥类：

```python
# signxml/algorithms.py:111-113
ML_DSA_44 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44"
ML_DSA_65 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65"
ML_DSA_87 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87"

# signxml/_mldsa.py:24-33（cryptography 含 mldsa 模块时）
_private_key_types = {
    SignatureMethod.ML_DSA_44: mldsa.MLDSA44PrivateKey,
    SignatureMethod.ML_DSA_65: mldsa.MLDSA65PrivateKey,
    SignatureMethod.ML_DSA_87: mldsa.MLDSA87PrivateKey,
}
_public_key_types = {
    SignatureMethod.ML_DSA_44: mldsa.MLDSA44PublicKey,
    SignatureMethod.ML_DSA_65: mldsa.MLDSA65PublicKey,
    SignatureMethod.ML_DSA_87: mldsa.MLDSA87PublicKey,
}
```

在取证环境（Python 3.12.3、cryptography 50.0.2、其 wheel 链接的 OpenSSL 4.0.3、lxml 6.2.1）实测的一组对应尺寸，可作为部署时的“指纹”旁证：

| 参数集 | XML 片段 / 枚举 | 私钥类 | 公钥类 | ML-DSA 原始签名长度（实测） | 公钥 SPKI DER 长度（实测） | 签名上下文 |
|---|---|---|---|---:|---:|---|
| ML-DSA-44 | `ml-dsa-44` / `ML_DSA_44` | `MLDSA44PrivateKey` | `MLDSA44PublicKey` | **2420 B** | 1334 B | 应用自定义，≤255 B |
| ML-DSA-65 | `ml-dsa-65` / `ML_DSA_65` | `MLDSA65PrivateKey` | `MLDSA65PublicKey` | **3309 B** | 1974 B | 应用自定义，≤255 B（xmlsec 向量使用 `A context string\n`） |
| ML-DSA-87 | `ml-dsa-87` / `ML_DSA_87` | `MLDSA87PrivateKey` | `MLDSA87PublicKey` | **4627 B** | 2614 B | 应用自定义，≤255 B |

这些长度与 FIPS 204 各参数集的固定签名/公钥规模一致；XML 中 `SignatureValue` 是这段原始签名的 base64（**不是** DER、也不做 ECDSA/DSA 那种 r||s 定宽转换，见 [第 6 节](#6-签章集成保留的通用行为)）。

匹配在代码中有四个强制检查点，构成一条从部署到验签的诊断链：

```
部署环境 backend 能否 import mldsa？
   │  否 → 证据 A：InvalidInput「ML-DSA requires cryptography 47 ...」(_mldsa.py:41)
   ▼
签名端 XMLSigner(signature_algorithm=ML_DSA_xx, signature_context=...)
   │  构造时 _validate_signature_context：context 必须 bytes ≤255；
   │  非 ML-DSA 方法不允许带 context（_mldsa.py:36-43；signer.py:120）
   ▼
sign(key=...)：加载/接收密钥后 isinstance(key, _private_key_types[sign_alg])
   │  不符 → 证据 B：signer.py:273 / 275 的 InvalidInput（对象、PEM 同路径）
   ▼
生成 XML：Algorithm URI = 枚举值；ML-DSA 公钥写入 dsig11:DEREncodedKeyValue；
         非空 context 写入 dsig-more26:SignatureContext(base64)（signer.py:501-508, 557-560）
   ▼
验签端 SignatureMethod(uri) → 配置白名单 check_signature_alg_expected
   │  不在 expect_config.signature_methods → 证据 B：verifier.py:415「forbidden by configuration」
   ▼
_get_signature_context：基数/命名空间/Schema/长度 → 可选 config.signature_context 钉扎
   │  context 非法 → InvalidInput「Invalid SignatureContext」；钉扎不一致 → InvalidSignature(verifier.py:247/253)
   ▼
从 DEREncodedKeyValue / X.509 证书 / KeyValue 取得公钥
   │  isinstance(key, _public_key_types[signature_alg]) 失败
   │  → 证据 B：verifier.py:177「requires a matching ML-DSA public key」
   ▼
key.verify(raw_signature, signed_info_c14n, context)
      失败 → InvalidSignature「ML-DSA signature mismatch」（证据 C 之下的真实密码学失败）
```

---

## 3. 证据 A：后端缺能力（backend capability missing）

### 3.1 实现机制：导入期降级 + 调用期显式门

`signxml/_mldsa.py:13-20` 对 `mldsa` 模块的导入做了防御：

```python
try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # cryptography < 47
    if not TYPE_CHECKING:
        _MLDSAPrivateKey = NoReturn
        _MLDSAPublicKey = NoReturn
    _private_key_types = {}
    _public_key_types = {}
```

注意 `pyproject.toml:31` 声明的依赖下限是 `cryptography >= 45`（为 X.509 Extension Policy），也就是说**仅按包依赖装到 cryptography 45/46 的部署同样没有 `mldsa` 模块**。此时 SignXML 不会在 `import signxml` 时崩溃，而是把两张类型表置空；真正使用 ML-DSA 时由 `_validate_signature_context` 给出可操作的错误（`signxml/_mldsa.py:39-41`）：

```python
if signature_algorithm.name.startswith("ML_DSA_"):
    if not _public_key_types:
        raise InvalidInput("ML-DSA requires cryptography 47 or later with an ML-DSA-capable backend")
```

### 3.2 实测证据：对照环境 cryptography 41.0.7（无 mldsa）

用系统 Python 的 cryptography 41.0.7（`/usr/lib/python3/dist-packages/cryptography`，该版本 `asymmetric` 包下没有 `mldsa`）运行同一探针，得到：

```text
cryptography 41.0.7 from /tmp/mldsa-probe/ppath/cryptography/__init__.py
mldsa module import: FAILED -> ImportError: cannot import name 'mldsa' from
  'cryptography.hazmat.primitives.asymmetric' (.../cryptography/hazmat/primitives/asymmetric/__init__.py)
_private_key_types = {}
_public_key_types  = {}

============================================================================================
SCENARIO [missing]: backend lacks ML-DSA ... construct ML-DSA signer
--------------------------------------------------------------------------------------------
RAISED: signxml.exceptions.InvalidInput
MESSAGE: ML-DSA requires cryptography 47 or later with an ML-DSA-capable backend
  traceback frame: _mldsa_capability_probe.py:66 in backend_gate
  traceback frame: signxml/signer.py:120 in __init__
  traceback frame: signxml/_mldsa.py:41 in _validate_signature_context
```

验签侧同样在**任何密码学校验之前**命中同一道门——直接验证仓库自带的 xmlsec ML-DSA-44 夹具：

```text
RAISED: signxml.exceptions.InvalidInput
MESSAGE: ML-DSA requires cryptography 47 or later with an ML-DSA-capable backend
  frame: signxml/verifier.py:581 in verify            # self._get_signature_context(...)
  frame: signxml/verifier.py:249 in _get_signature_context
  frame: signxml/_mldsa.py:41 in _validate_signature_context
```

而在同一旧后端上，默认 RSA 签章集成照常工作：

```text
SCENARIO [missing]: generic integration unaffected: default RSA sign/verify under same backend
RESULT: OK -> RSA_SHA256 sign+verify still works
```

这组对照证明：报错不是 XML 签章管线损坏，也不是签名值问题，而是 **ML-DSA 能力在该后端不存在**。

### 3.3 第二层能力缺口：模块在、后端不支持

`mldsa` 模块存在只说明 cryptography 版本 ≥47；若其链接的 OpenSSL 未编译 ML-DSA（典型为 OpenSSL 3.5 之前的版本），密钥生成/加载/验签会抛 `cryptography.exceptions.UnsupportedAlgorithm`。仓库测试对此采用“跳过而非失败”的约定，也是部署诊断的一部分：

- `test/test.py:60-76` 的 `_mldsa_test_keys()`：`ImportError` → 返回空表；逐个参数集 `MLDSAxxPrivateKey.generate()` 捕获 `UnsupportedAlgorithm` 并跳过该参数集；`TestMLDSA.setUpClass`（`test/test.py:1629-1634`）在所用参数集不可用时 `skipTest("ML-DSA is unavailable in the cryptography backend")`。
- `test/test_modern_interop.py:47-52`：导入 `mldsa` 并试生成 `MLDSA44PrivateKey`，捕获 `(ImportError, UnsupportedAlgorithm)` 后 `self.skipTest("ML-DSA is unavailable in this cryptography build")`。
- ML-DSA X.509 证书路径要求更高：`test/test.py:1732-1734` 用 `skipUnless(hasattr(x509.oid.PublicKeyAlgorithmOID, "ML_DSA_44"), "ML-DSA certificates require cryptography 49")` 守护 `test_certificate`。

> 部署注意：能力取决于 **cryptography 实际链接的 OpenSSL**，不是操作系统 `openssl` 命令。本取证机的系统 `openssl` CLI 是 3.0.13（不支持 ML-DSA），但用户站点的 cryptography 50.0.2 wheel 自带/链接 OpenSSL 4.0.3（`Binding().ffi.string(Binding().lib.OPENSSL_VERSION_TEXT)` 实测 `OpenSSL 4.0.3 29 Sep 2026`），三组密钥均可生成、签名、验签。

**处置**：升级到 cryptography ≥47（需要 ML-DSA 证书则 ≥49），并确认其后端支持 ML-DSA；上线前用[第 7 节](#7-复现与部署自检)的一行自检确认，而不是先怀疑签名。

---

## 4. 证据 B：密钥类型与方法标识不符（type / identifier mismatch）

这是“三组标识不匹配”最常见的部署错误：方法 URI 声明的是参数集 X，手里的密钥/证书/外部公钥却是参数集 Y，或者把 ML-DSA 密钥配给了 RSA/EC/DSA 方法。实现全部用**字典映射后的精确类判定**（`isinstance`），不依赖名字前缀或哈希猜测，且每个错误消息都同时点名方法枚举和期望密钥类型。

以下输出均在 cryptography 50.0.2 完整能力环境下实测。

### B1. 签名端：方法 `ML_DSA_44` + `MLDSA65PrivateKey` 对象

```text
SCENARIO: key type mismatch (sign): method ML_DSA_44 + MLDSA65PrivateKey object
RAISED: signxml.exceptions.InvalidInput
MESSAGE: Signature method ML_DSA_44 requires a matching ML-DSA private key
  traceback frame: signxml/signer.py:273 in sign
```

对应代码（`signxml/signer.py:270-275`）：

```python
if not isinstance(key, ExternalSigningKey):
    expected_key_type = _private_key_types.get(self.sign_alg)
    if expected_key_type is not None and not isinstance(signing_settings.key, expected_key_type):
        raise InvalidInput(f"Signature method {self.sign_alg.name} requires a matching ML-DSA private key")
    if expected_key_type is None and isinstance(signing_settings.key, tuple(_private_key_types.values())):
        raise InvalidInput(f"Signature method {self.sign_alg.name} is incompatible with an ML-DSA key")
```

反向（`ML_DSA_65` 配 `MLDSA44` 等）命中同一分支，消息中的方法名随 `self.sign_alg.name` 变化。仓库测试 `TestMLDSA.test_algorithm_and_key_matching` 固定了这一契约（`test/test.py:1703-1704`）：

```python
with self.assertRaises(InvalidInput):
    XMLSigner(signature_algorithm=other).sign(etree.Element("Test"), key=self.key)  # 44 的 key 配 65 的方法
```

### B2. 签名端：PEM 路径同样被严格诊断

传入 PEM 字符串/字节时先经 `load_pem_private_key`（`signxml/signer.py:266-267`）还原为具体密钥类，再走同一个 `isinstance` 检查。实测把 MLDSA65 的 PKCS#8 PEM 交给 `ML_DSA_44` 签名器：

```text
SCENARIO: key type mismatch (sign, PEM path): method ML_DSA_44 + PEM holding MLDSA65 key
RAISED: signxml.exceptions.InvalidInput
MESSAGE: Signature method ML_DSA_44 requires a matching ML-DSA private key
  traceback frame: signxml/signer.py:273 in sign
```

即“密钥文件是 ML-DSA 但参数集与 XML 方法不符”不会在加载期含糊过去，也不会等到验签才暴露。

### B3. 跨算法族：`RSA_SHA256` 方法 + ML-DSA 私钥

```text
SCENARIO: key type mismatch (sign): RSA_SHA256 method + ML-DSA private key
RAISED: signxml.exceptions.InvalidInput
MESSAGE: Signature method RSA_SHA256 is incompatible with an ML-DSA key
  traceback frame: signxml/signer.py:275 in sign
```

这覆盖了“把 ML-DSA 设备/密钥当成 RSA 密钥接入既有 RSA 签章配置”的典型接线错误。反之，若 `ML_DSA_*` 方法拿到 RSA/EC/DSA 密钥对象，`expected_key_type` 非空而 `isinstance` 失败，同样报 B1 的 “requires a matching ML-DSA private key”。

### B4. 验签端：XML 方法 URI 与 KeyInfo 公钥参数集不一致（核心证据）

先用 ML-DSA-44 密钥正常签章（无证书时公钥写入 `dsig11:DEREncodedKeyValue`），再把 `SignatureMethod/@Algorithm` 改写为 `ml-dsa-65`，模拟“XML 方法标识被替换/配置选错/对端文档声明与密钥不符”：

```text
SCENARIO: key/method mismatch (verify): signature is ML-DSA-44 key,
          Method URI rewritten to ml-dsa-65
RAISED: signxml.exceptions.InvalidInput
MESSAGE: Signature method ML_DSA_65 requires a matching ML-DSA public key
  traceback frame: signxml/verifier.py:691 in verify
  traceback frame: signxml/verifier.py:177 in _verify_signature_with_pubkey
```

对应代码（`signxml/verifier.py:166-177`）：

```python
if der_encoded_key_value is not None:
    key = load_der_public_key(b64decode(der_encoded_key_value.text))
elif signing_certificate is not None:
    key = signing_certificate.public_key()
elif key_value is None:
    raise InvalidInput("Expected one of key_value, der_encoded_key_value, or signing_certificate to be set")

expected_key_type = _public_key_types.get(signature_alg)
if expected_key_type is not None:
    if key_value is not None or not isinstance(key, expected_key_type):
        raise InvalidInput(f"Signature method {signature_alg.name} requires a matching ML-DSA public key")
```

`load_der_public_key` 从 DER 还原出的是 `MLDSA44PublicKey`，而 `ML_DSA_65` 期望 `MLDSA65PublicKey`，精确类型判定失败——**此时尚未调用 `key.verify`**。同一场景在 `test/test.py:1705-1707` 有回归测试：

```python
signed.find(".//ds:SignatureMethod", namespaces).set("Algorithm", other.value)  # other = ML_DSA_65
with self.assertRaises(InvalidInput):
    XMLVerifier().verify(signed, expect_config=self.config)
```

X.509 路径同理：若 `X509Data`/`x509_cert` 里是 RSA 或另一参数集的 ML-DSA 证书，`signing_certificate.public_key()` 过不了同一个 `isinstance`，异常仍是 `InvalidInput`（该检查位于 `verifier.py:658-665` 的 `try` 内，但该 `try` 只捕获 `cryptography.exceptions.InvalidSignature`，不会把 `InvalidInput` 包装成验签失败）。

### B5. 策略层：方法不在 `SignatureConfiguration.signature_methods` 白名单

```text
SCENARIO: policy mismatch (verify config): document method ML_DSA_44 not in allowed {ML_DSA_65}
RAISED: signxml.exceptions.InvalidInput
MESSAGE: Signature method ML_DSA_44 forbidden by configuration
  traceback frame: signxml/verifier.py:580 in verify
  traceback frame: signxml/verifier.py:415 in check_signature_alg_expected
```

默认配置的白名单是“除 SHA1 外的全部枚举”（`signxml/verifier.py:71`），所以三个 ML-DSA 方法默认都被允许；但部署指南要求按应用预期收窄（`SignatureConfiguration.signature_methods` 的文档字符串亦如此建议）。收窄后，URI 与策略不符会在解析阶段（`verifier.py:579-580`）立即报 “forbidden by configuration”，这同样不是验签失败。`test/test.py:1700-1702` 覆盖了 44 文档用 `{ML_DSA_65}` 配置被拒。

### B6. 外部设备/HSM 提供者：`ExternalSigningKey` 公钥与请求方法不符

ML-DSA 私钥留在设备侧、经 `ExternalSigningKey` + 回调接入时，`sign()` 在调用回调**之前**先做算法兼容性检查（`signxml/signer.py:240-241` → `signxml/external.py:113-124`）：

```text
SCENARIO: external provider mismatch: ExternalSigningKey wraps MLDSA44 public key,
          signer requests ML_DSA_87
RAISED: signxml.exceptions.InvalidInput
MESSAGE: Signature method ML_DSA_87 is incompatible with the external public key
  traceback frame: signxml/signer.py:241 in sign
  traceback frame: signxml/external.py:124 in _check_signature_algorithm
```

```python
# signxml/external.py:120-124
else:
    expected_key_type = _public_key_types.get(algorithm)
    supported = expected_key_type is not None and isinstance(self._public_key, expected_key_type)
if not supported:
    raise InvalidInput(f"Signature method {algorithm.name} is incompatible with the external public key")
```

`test_external_provider`（`test/test.py:1719-1727`）断言该错误发生时回调**没有被第二次调用**（`callback.assert_called_once()` 保持此前 44 成功签名的一次），即设备能力/密钥类型错配不会产生任何 provider 调用。构造 `ExternalSigningKey` 本身也要求公钥属于 RSA/EC/DSA/ML-DSA 公钥类之一（`external.py:93-96`）。

### B7. KeyInfo 歧义：`KeyValue`/`DEREncodedKeyValue` 与证书不一致

ML-DSA 公钥的标准表达是 `dsig11:DEREncodedKeyValue`（DER SubjectPublicKeyInfo），SignXML 不会为 ML-DSA 生成 `ds:KeyValue` 下的 RSA/DSA/EC 子元素（`signxml/signer.py:557-560`）。验签时的歧义核对因此有两条专门规则：

- 对 ML-DSA 方法若出现 `ds:KeyValue`，`_check_key_value_matches_cert_public_key` 直接返回 `False`（`signxml/verifier.py:781-784`），随后 `_match_key_values` 抛出：
  `InvalidInput: Both X509Data and KeyValue found and they represent different public keys. Use verify(ignore_ambiguous_key_info=True) ...`（`verifier.py:387-394`）。
- `DEREncodedKeyValue` 与 X.509 证书公钥按 DER 公钥相等性比较（`verifier.py:827-832`，ML-DSA 走 `return der_public_key == public_key`）；不一致时抛出对应的 “Both X509Data and DEREncodedKeyValue found and they represent different public keys ...”（`verifier.py:398-407`）。`test_certificate` 把 `DEREncodedKeyValue` 替换为另一把 MLDSA44 公钥后断言 `assertRaisesRegex(InvalidInput, "different")`（`test/test.py:1758-1764`）。

### B8. 上下文（SignatureContext）维度的两类诊断

上下文是 ML-DSA 三方匹配之外的第四项应用级约定，其错误被刻意区分：

- **结构/编码非法**（重复元素、非 ML-DSA 上出现、base64 非法、超过 255 字节、空 base64 解码为空串等）：`_get_signature_context` 用 `xmldsig-more-2026.xsd`（`SignatureContextType` 为 `base64Binary` 且 `maxLength=255`，见 `signxml/schemas/xmldsig-more-2026.xsd:7-13`）显式断言，失败转 `InvalidInput("Invalid SignatureContext")`（`verifier.py:238-247`）；即便调用方关闭通用 schema 校验，这段校验仍执行（注释见 `verifier.py:241`）。回归用例见 `test/test.py:1674-1696`（含把 Algorithm 改成 RSA_SHA256 后携带 `SignatureContext` 必须报含 “Context” 的 `InvalidInput`）。
- **应用钉扎不一致**：`SignatureConfiguration.signature_context` 指定期望值而文档上下文不同时，抛出的是 `InvalidSignature("SignatureContext does not match the expected signature context")`（`verifier.py:250-253`，实测见下）。它发生在密码学验证之前，但语义上属于“签名参数与部署策略不匹配”，消息本身已足够定位，不应被改写成笼统验签失败。

```text
SCENARIO: context mismatch (verify pin): signed context b'app-context' vs config pin b'unexpected-context'
RAISED: signxml.exceptions.InvalidSignature
MESSAGE: SignatureContext does not match the expected signature context
  traceback frame: signxml/verifier.py:253 in _get_signature_context
```

### B 类诊断的共同特征

- 全部是 `signxml.exceptions.InvalidInput`（B8 钉扎除外，它有独立的 `InvalidSignature` 精确消息）；
- 全部在 `cryptography` 的 `key.verify` / provider 回调返回结果自检之前或之外抛出；
- 消息包含可直接操作的信息：方法枚举名（`ML_DSA_xx` / `RSA_SHA256`）、期望的密钥族、配置项名称或 KeyInfo 元素名；
- 对应行为均有仓库内单元/互操作测试固定，升级依赖或改动接线时这些测试就是诊断契约。

---

## 5. 证据 C：正确匹配（correct match）

当 URI 片段、密钥参数集、后端能力、上下文四者一致时，SignXML 走与其它算法相同的 XML 管线，仅把最终原语换成 ML-DSA 的消息模式签名。实测矩阵（每个参数集独立生成密钥、指定对应方法与上下文、签名后用收窄到单一方法且钉扎上下文的配置验签）：

```text
cryptography 50.0.2 ... mldsa module import: OK
_private_key_types = {'ML_DSA_44': 'MLDSA44PrivateKey', 'ML_DSA_65': 'MLDSA65PrivateKey', 'ML_DSA_87': 'MLDSA87PrivateKey'}
_public_key_types  = {'ML_DSA_44': 'MLDSA44PublicKey',  'ML_DSA_65': 'MLDSA65PublicKey',  'ML_DSA_87': 'MLDSA87PublicKey'}

SCENARIO: correct match: 44/65/87 method URI + key type + context all aligned
RESULT: OK ->
  ML_DSA_44: URI=http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44 | SignatureContext=absent | DEREncodedKeyValue=yes | sig=2420B | verify=OK
  ML_DSA_65: URI=http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65 | SignatureContext=present | DEREncodedKeyValue=yes | sig=3309B | verify=OK
  ML_DSA_87: URI=http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87 | SignatureContext=absent | DEREncodedKeyValue=yes | sig=4627B | verify=OK
```

仓库自带的 **xmlsec 互操作向量**（`test/interop-modern/ml-dsa/ml-dsa-44.xml`、`ml-dsa-65.xml`、`ml-dsa-87.xml`）是外部实现产生的真实 ML-DSA XML 签名；其中 65 号向量的 `SignatureContext` 为 `QSBjb250ZXh0IHN0cmluZwo=`（即 `A context string\n`），摘要算法为 SHA-512、规范化为 `REC-xml-c14n-20010315`、Reference 带 enveloped 变换。三个夹具在本环境全部验通：

```text
SCENARIO: correct match: shipped xmlsec interop fixtures verify
RESULT: OK ->
  ml-dsa-44.xml from xmlsec vectors: verified, Data='Hello, World!'
  ml-dsa-65.xml from xmlsec vectors: verified, Data='Hello, World!'
  ml-dsa-87.xml from xmlsec vectors: verified, Data='Hello, World!'
```

对应测试 `TestModernInterop.test_xmlsec_ml_dsa`（`test/test_modern_interop.py:46-67`）对每个方法用 `SignatureConfiguration(require_x509=False, signature_methods=frozenset({method}), signature_context=context)` 验签，并断言签名后的数据节点为 `{urn:envelope}Envelope/{urn:envelope}Data` 且文本为 `Hello, World!`。

其余“正确匹配”证据：

- **往返与上下文边界**：`TestMLDSA.test_pure_signatures_and_context`（`test/test.py:1636-1672`）覆盖 `b""` 与 `bytes(range(255))` 两种上下文、`"ml-dsa-44"` 片段字符串构造、PEM 密钥输入、生成 XML 中 URI/上下文元素的断言、用 cryptography 直接对 C14N `SignedInfo` 验签、`VerifyResult.signature_key` 与原公钥相等、上下文钉扎的接受/拒绝，以及上下文 base64 中夹带合法空白（换行/空格/制表符）仍可验。
- **外部提供者快乐路径**：`test_external_provider`（`test/test.py:1709-1718`）验证回调收到的 `SigningRequest` 携带 `(signature_context=b"application", signature_algorithm=ML_DSA_44)`，且回调只调用一次；`SigningRequest.digest`/`.hash_algorithm` 对纯 ML-DSA 抛 `InvalidInput`（`external.py:40-56`），`ExternalSigningKey.key_size` 对 ML-DSA 抛 `InvalidInput`（`external.py:106-111`）——ML-DSA 是消息模式、按命名参数集而非位长标识。
- **证书路径**：`test_certificate`（`test/test.py:1735-1764`，cryptography ≥49）用 ML-DSA-44 密钥自签 X.509 证书，经 `x509_cert=cert` 验签通过；`always_add_key_value=True` 时签名中出现 `dsig11:DEREncodedKeyValue` 并与证书匹配。
- **真实密码学失败的对照**：在方法与密钥类型完全匹配的前提下翻转 `SignatureValue` 一个字节，得到的才是笼统意义上的“验签失败”，且消息精确：

```text
SCENARIO: cryptographic mismatch (same method+key type, corrupted SignatureValue)
RAISED: signxml.exceptions.InvalidSignature
MESSAGE: ML-DSA signature mismatch
  traceback frame: signxml/verifier.py:181 in _verify_signature_with_pubkey
```

  外部回调若返回“用空上下文签出”的签名（即设备侧忽略了 `request.signature_context`），`ExternalSigningKey.sign` 的结果自检会捕获 cryptography `InvalidSignature`/`ValueError` 并转成 `InvalidSignature("External signer returned a signature that does not match the request and public key")`（`external.py:148-153`，实测与 `test/test.py:1728-1730` 一致）。

- **测试套件运行结果**（本环境）：
  - `python3 test/test.py` → `Ran 68 tests in 56.9s — OK`；
  - `python3 test/test.py TestMLDSA -v` → 5 个用例全部 `ok`；
  - `python3 test/test_modern_interop.py TestModernInterop.test_xmlsec_ml_dsa -v` → `OK`（3 个参数集 subTest 通过）。

### 推荐的正确部署配置形态

```python
from signxml import XMLSigner, XMLVerifier, SignatureConfiguration, SignatureMethod

METHOD = SignatureMethod.ML_DSA_65          # 必须与设备/密钥参数集、XML URI 三者一致
CONTEXT = b"my-application-v1"              # 应用专属上下文，<=255 字节；不使用则 b""

signer = XMLSigner(signature_algorithm=METHOD, signature_context=CONTEXT)
signed = signer.sign(xml_element, key=ml_dsa_65_private_key_or_pem)  # 必须是 MLDSA65* 密钥

config = SignatureConfiguration(
    require_x509=False,                     # 或 True 并走 ML-DSA X.509 证书链（cryptography>=49）
    signature_methods=frozenset({METHOD}),  # 收窄白名单，拒绝其它参数集
    signature_context=CONTEXT,              # 钉扎上下文；None 表示沿用文档内 SignatureContext
)
result = XMLVerifier().verify(signed, expect_config=config)
```

设备/HSM 场景把 `key=` 换成 `ExternalSigningKey(public_key=MLDSA65PublicKey, signer=callback)`，回调必须用 `SigningRequest.data`（规范化 `SignedInfo`）和 `SigningRequest.signature_context` 做**消息模式** ML-DSA 签名并返回原始签名字节。

---

## 6. 签章集成保留的通用行为

ML-DSA 不是另起一套签章流程，而是在 SignXML 既有、算法无关的 XMLDSig 管线中增加三个枚举值、两张类型映射表和一个消息模式原语分支。以下通用行为对 ML-DSA 同样成立，部署排障时可以直接复用对 RSA/ECDSA 的既有心智模型：

1. **同一套算法标识与枚举解析契约。** 方法仍以 `SignatureMethod` 枚举表达，支持完整 URI 或 `#` 片段经 `FragmentLookupMixin.from_fragment` 解析（`algorithms.py:40-46, 87-113`；签名端 `signer.py:116-119`，验签端 `verifier.py:579` 直接 `SignatureMethod(uri)`）。`SignatureMethod` 的 `_missing_` 会把无法识别的 URI 转成 `InvalidInput("Unrecognized SignatureMethod: ...")`（`algorithms.py:49-52`），因此拼写错误的方法标识同样是输入诊断而非验签失败。配置白名单机制 `check_signature_alg_expected`（`verifier.py:413-415`）对所有算法一视同仁。

2. **引用、规范化与摘要管线完全不变。** 每个 `Reference` 的 `Transforms`、`DigestMethod`、`DigestValue` 仍由 `_build_sig` 构造（`signer.py:509-531`）；被签内容仍经 C14N（默认 `Canonical XML 1.1`，`signer.py:109`；向量/测试也使用 exc-c14n 或 2001 C14N）。验签时 `_apply_transforms`、引用解析、注释剔除、摘要比对（`verifier.py:722-751`）原样复用；内容被篡改时首先得到的是 `InvalidDigest("Digest mismatch for reference ...")`（`verifier.py:750-751`），与签名算法无关。三种构造方式（enveloped/enveloping/detached）、占位 `Signature[@Id='placeholder']` 处理、`SignatureReference` 选项、`SignatureProperties`、`signature_annotators` 扩展点均不受影响。

3. **被签的字节仍是规范化后的 `SignedInfo`。** ML-DSA 分支签的是 `signed_info_c14n`（`signer.py:297-315`），与 RSA/ECDSA/DSA 签的是同一份字节；区别仅在原语调用：ML-DSA 是纯消息模式 `key.sign(signed_info_c14n, self.signature_context)`（`signer.py:314-315`），**不经过** `digest_algorithm_implementations` 哈希/填充分派（`signer.py:317-331`）——三张 ML-DSA 枚举也确实没有出现在 `digest_algorithm_implementations` 表中（`algorithms.py:167-207`）。这与 ML-DSA 内部自带域分离哈希、支持上下文的设计一致。

4. **签名值编码与长度约定不变，格式转换按算法族分支。** `SignatureValue` 一律 base64 写入/解码（`signer.py:342`、`verifier.py:595`）。DSA/ECDSA 特有的“DER Dss-Sig-Value ↔ XMLDSig 定宽 r||s”转换（`signer.py:332-340`、`verifier.py:256-263`）只对 `DSA_`/`ECDSA_` 前缀生效；ML-DSA 与 RSA 一样直接使用密码学原语的原始输出（实测 2420/3309/4627 字节），因此能直接与 xmlsec 等外部实现的向量互通。

5. **KeyInfo 框架不变，仅 ML-DSA 换用 `DEREncodedKeyValue` 承载公钥。** `_add_key_info` 注解器、`KeyName`、`X509Data`/证书链、自定义 `key_info`、`always_add_key_value` 语义全部保留（`signer.py:387-409`）。ML-DSA 因 `ds:KeyValue` 没有对应结构，复用 XMLDSig 1.1 的 `dsig11:DEREncodedKeyValue` 写入 DER SPKI（`signer.py:557-560`）；验签端的密钥来源优先级（DEREncodedKeyValue → 签名内/外部 X.509 证书 → KeyValue，`verifier.py:166-172`）和 `ignore_ambiguous_key_info` 歧义核对（`verifier.py:382-407`）是通用机制，ML-DSA 只是增加了“DER 公钥相等”和“ML-DSA 方法下出现 ds:KeyValue 即不一致”两条判定。

6. **信任建立与证书验证路径不变。** 默认 `require_x509=True` 时仍走证书链验证（系统 CA 存储 / `ca_pem_file` / `x509_cert` 钉扎 / `cert_resolver`）、有效期检查、`cert_subject_name`、`ee_policy`/`ca_policy`（`verifier.py:603-656`、`util` 中的 `X509CertChainVerifier`）。ML-DSA 证书只是新的公钥算法 OID，在 cryptography ≥49 下无需 SignXML 额外逻辑即可进入同一条路径；`require_x509=False` + `DEREncodedKeyValue` 的密钥直连模式与其它非证书签名一致，互操作测试即以此模式跑外部向量。

7. **外部签名提供者抽象保持 provider 无关且不做兜底。** `ExternalSigningKey`/`SigningRequest`（`signxml/external.py`）继续覆盖云 KMS、HSM、硬件令牌、OS 密钥库：SignXML 只在 `SignedInfo` 构建后调用回调一次，把规范化字节、方法枚举和（ML-DSA 专属的）上下文传入；回调异常原样传播，没有自动重试、没有本地密钥回退（类文档 `external.py:80-84`）；返回值必须是字节，SignXML 用配置公钥自检后才写入 XML（`external.py:126-154`）。ML-DSA 对该通用抽象的增量只是 `signature_context` 字段、`_check_signature_algorithm` 的参数集精确匹配，以及消息模式限制（`digest`/`hash_algorithm` 不可用）。

8. **异常分类与诊断边界是全算法通用的契约。** 输入/配置/能力/Schema/类型错误统一为 `InvalidInput`；引用摘要失败为 `InvalidDigest`（`exceptions.py:18-21`）；证书链与有效期失败为 `InvalidCertificate`（`exceptions.py:24-27`）；密码学验签失败为 `InvalidSignature`（`exceptions.py:12-15`，同时是 `cryptography.exceptions.InvalidSignature` 子类）。X.509 路径会把底层密码学异常包装为 `InvalidSignature("Signature verification failed: ...")`（`verifier.py:666-667`），而密钥直连路径保留 `_verify_signature_with_pubkey` 内的精确消息（ML-DSA 为 `"ML-DSA signature mismatch"`，`verifier.py:180-181`）。调用方应按异常类型分流，而不是把所有失败都读作“验签失败”。

9. **安全默认与 Schema 校验不变。** 解析器仍 `resolve_entities=False`、`no_network` 类防护由调用/默认解析器承担；`Manifest` 元素一律拒绝（`verifier.py:333-335`）；SHA1 方法在默认配置禁用（`signer.py:147-150`、`verifier.py:71,78`）；签名整体仍经打包 XSD 校验（`processor.py:23-42,78`、`verifier.py:769-779`），ML-DSA 的 `SignatureContext` 额外经 `xmldsig-more-2026.xsd` 校验基数与 255 字节上限。

10. **测试与能力降级约定不变。** 新算法遵循“后端不支持就 skip 并说明原因”的既有模式（与现代向量套件对 Manifest/XPath 变换/KeyName 等不支持特性的 skip 一致，`test/test_modern_interop.py:76-108`），CI 与部署环境可据 skip 数判断能力矩阵，而不会把缺能力误报为功能回归。

---

## 7. 复现与部署自检

### 7.1 一行后端能力自检

```bash
python3 -c "from cryptography.hazmat.primitives.asymmetric import mldsa; \
k=mldsa.MLDSA65PrivateKey.generate(); \
print('ML-DSA backend OK:', type(k).__name__, len(k.sign(b'x', b'ctx')))"
```

期望输出 `ML-DSA backend OK: MLDSA65PrivateKey 3309`（参数集不同长度不同）。若得到 `ImportError: cannot import name 'mldsa'` → 证据 A（cryptography <47）；若得到 `cryptography.exceptions.UnsupportedAlgorithm` → 后端 OpenSSL 不支持 ML-DSA。同时确认实际链接库版本：

```bash
python3 -c "from cryptography.hazmat.bindings.openssl.binding import Binding; \
print(Binding().ffi.string(Binding().lib.OPENSSL_VERSION_TEXT).decode())"
```

### 7.2 运行仓库内诊断契约测试

```bash
# ML-DSA 全部单元测试（能力不足时整类 skip）
python3 test/test.py TestMLDSA -v

# 三个 xmlsec ML-DSA 互操作向量（44/65/87，含上下文向量）
python3 test/test_modern_interop.py TestModernInterop.test_xmlsec_ml_dsa -v

# 全量回归（本环境实测 68 tests OK；现代互操作套件 2 个测试方法）
python3 test/test.py
python3 test/test_modern_interop.py
```

### 7.3 排障分流清单

按抛出的异常与消息对号入座：

| 观测到的异常/消息关键词 | 类别 | 立即核查项 |
|---|---|---|
| `InvalidInput: ML-DSA requires cryptography 47 or later with an ML-DSA-capable backend` | A 后端缺能力 | cryptography 版本与链接 OpenSSL；升级到 ≥47（证书 ≥49）；用 7.1 自检 |
| `InvalidInput: Signature method ML_DSA_xx requires a matching ML-DSA private/public key` | B 类型不符 | XML URI 片段 ↔ 密钥类参数集（含 PEM 内密钥、证书公钥、DEREncodedKeyValue、ExternalSigningKey 公钥） |
| `InvalidInput: Signature method <其它方法> is incompatible with an ML-DSA key` / `... incompatible with the external public key` | B 跨族/外部错配 | 签名方法选择与密钥族是否接线错误；设备内密钥参数集 |
| `InvalidInput: Signature method ML_DSA_xx forbidden by configuration` | B 策略白名单 | `SignatureConfiguration.signature_methods` 是否包含文档方法；收窄配置与部署预期是否一致 |
| `InvalidInput: Both X509Data and (DEREncoded)?KeyValue found ... different public keys` | B KeyInfo 歧义 | 证书、`DEREncodedKeyValue`、`KeyValue` 是否同一密钥；或按文档用 `ignore_ambiguous_key_info=True` |
| `InvalidInput: Invalid SignatureContext` / `SignatureContext is allowed once, on an ML-DSA SignatureMethod` | B 上下文结构 | base64 合法性、≤255 字节、基数、元素归属 |
| `InvalidSignature: SignatureContext does not match the expected signature context` | 上下文钉扎不一致 | `SignatureConfiguration.signature_context` 与签章方使用的上下文是否同一应用约定 |
| `InvalidSignature: ML-DSA signature mismatch`（或 `Signature verification failed: ...`） | C 之下的真实密码学失败 | 被签 `SignedInfo`/规范化是否变化、签名值是否损坏/截断、公钥是否对应、设备回调是否按请求上下文签名 |
| `InvalidDigest: Digest mismatch for reference ...` | 引用内容问题 | 数据是否被改动、C14n/Transforms 是否一致；与 ML-DSA 匹配无关 |
| `InvalidCertificate: ...` | 证书信任问题 | 证书链、CA、有效期、主体名、策略 |

**一句话给集成方**：先看异常类型和消息里点名的方法名/密钥类型/后端门——A 类修环境，B 类修三方标识接线，只有 `InvalidSignature` + `ML-DSA signature mismatch` 才进入“签名/内容/密钥真值”的验签失败排查。

---

## 8. 证据来源索引

| 主题 | 位置 |
|---|---|
| 三个 ML-DSA XML 方法 URI | `signxml/algorithms.py:111-113` |
| 2026/08 命名空间常量 `dsig_more26` | `signxml/util/__init__.py:42` |
| 后端导入降级与三组密钥类型映射 | `signxml/_mldsa.py:13-33` |
| 上下文/后端能力校验（精确错误消息） | `signxml/_mldsa.py:36-43` |
| 签名器构造时校验上下文 | `signxml/signer.py:104-121` |
| 签名端密钥类型双向匹配 | `signxml/signer.py:263-275` |
| 外部密钥算法预检 | `signxml/signer.py:240-251`；`signxml/external.py:113-124` |
| ML-DSA 消息模式签名调用（带 context） | `signxml/signer.py:310-315` |
| DSA/ECDSA 专用 DSS 转换（ML-DSA 不经过） | `signxml/signer.py:332-340` |
| SignatureMethod 与 SignatureContext XML 生成 | `signxml/signer.py:501-508` |
| ML-DSA 公钥写入 DEREncodedKeyValue | `signxml/signer.py:552-560` |
| 默认方法白名单（含三个 ML-DSA） | `signxml/verifier.py:71` |
| 验签公钥类型匹配与 `ML-DSA signature mismatch` | `signxml/verifier.py:155-182` |
| SignatureContext 解析/Schema/钉扎 | `signxml/verifier.py:234-254` |
| 方法解析与白名单检查 | `signxml/verifier.py:413-415, 579-581` |
| X.509 路径异常包装 | `signxml/verifier.py:658-667` |
| 无 X.509 的 KeyInfo 验签路径 | `signxml/verifier.py:687-698` |
| KeyInfo 歧义核对（ML-DSA 规则） | `signxml/verifier.py:382-407, 781-784, 827-832` |
| 引用摘要失败分类 | `signxml/verifier.py:750-751` |
| `SigningRequest`（ML-DSA 仅消息模式） | `signxml/external.py:18-56` |
| `ExternalSigningKey` 构造/key_size/自检 | `signxml/external.py:87-154` |
| 异常类型层级 | `signxml/exceptions.py:8-31` |
| SignatureContext XML Schema（base64Binary, maxLength 255） | `signxml/schemas/xmldsig-more-2026.xsd:7-13` |
| ML-DSA 单元测试（匹配/上下文/外部/证书） | `test/test.py:60-76, 1624-1764` |
| xmlsec ML-DSA 向量测试与夹具 | `test/test_modern_interop.py:46-67`；`test/interop-modern/ml-dsa/ml-dsa-{44,65,87}.xml` |
| 依赖版本声明（cryptography ≥45） | `pyproject.toml:29-31` |

*本文所有“实测”输出采集于 2026-12-06：完整能力环境为 `/usr/bin/python3`（Python 3.12.3）+ cryptography 50.0.2（用户站点，链接 OpenSSL 4.0.3）+ lxml 6.2.1；缺能力对照环境为同一 Python 解释器加载系统 `/usr/lib/python3/dist-packages` 的 cryptography 41.0.7（无 `mldsa` 模块）。仓库测试在完整能力环境下全绿。*
