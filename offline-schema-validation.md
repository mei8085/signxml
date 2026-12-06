# 离线验签：本地 XSD 读取、模式尝试顺序、缓存归属与错误边界

> 分析对象：SignXML `v5.4.0`（commit `2786396`，分支 `task/866`）
> 适用场景：离线验签 / 归档核验工具首次读取随包本地 XSD 与进程内 schema 缓存，对普通 XML Signature 与 XAdES 签名出具报告。
> 本文所有行为结论均来自对当前源码的逐行追踪，以及在本仓库环境（Python 3.12、lxml 6.2.1、cryptography 50）中运行的实测探针；仓库自带测试全套通过（`test/test.py`：68 passed / 181 subtests）。

## 0. 核心结论（先读）

1. **实现里存在三条彼此独立的判定/故障通道**，离线报告必须分开呈现，不能合并成一个"通过/不通过"：
   - **结构符合性通道**：`lxml.etree.XMLSchema.assertValid()` 对 `ds:Signature` 子树做 XSD 校验。文档不合规时抛出的是**裸 `lxml.etree.DocumentInvalid`**（它不是 `signxml.exceptions.SignXMLException`）。
   - **签名数学通道**：SignedInfo 规范化后的密码学验签、Reference 摘要、证书链与 XAdES 属性摘要。失败时抛出 `signxml.InvalidSignature` 家族（`InvalidDigest`、`InvalidCertificate` 都是其子类）。
   - **结构资源通道（环境故障态）**：XSD 文件缺失、XSD 自身损坏、跨目录 `schemaLocation` 传递依赖断裂。此时抛出的是**裸内置 `FileNotFoundError` 或 `lxml.etree.XMLSchemaParseError` / `lxml.etree.XMLSyntaxError`**，发生在任何密码学运算之前。它既不是"结构不符合规范"，也不是"签名数学失败"，而是**结构校验无法执行（not evaluated）**。
2. **普通签章只有一个校验入口** `xmldsig1-schema.xsd`，它通过同目录 `include`/`import` 拉起 `xmldsig-core-schema.xsd`、`xmldsig11-schema.xsd`、`xmldsig-more-2026.xsd` 四个文件的依赖闭包。
3. **XAdES 有三个入口，按声明顺序做"首个通过即返回"的 OR 级联**：`XAdESv141.xsd` → `XAdES01903v141-201601.xsd` → `XAdES01903v141-201506.xsd`。实测 SignXML 自己签发的 XAdES 在**第 1 个 schema 上必然失败**（默认产出的 `xades:SigningCertificateV2` 位于 v1.3.2 命名空间，而 `XAdESv141.xsd` 链式引入的旧版 `XAdES.xsd` 不声明该元素），**第 2 个 schema 通过**，循环随即返回；第 3 个在正常流程中不会被尝试。
4. **缓存分两层 Python 缓存 + 一层 libxml2 内部解析**：`signxml.processor.get_schema` 上的 `@lru_cache` 是进程级、按裸文件名共享的编译产物缓存；`XMLProcessor._schemas` 是每个具体验证器类各自持有的一份有序 schema 列表（带锁、懒构建），但列表中的 `XMLSchema` 对象与 L1 是同一对象。**缓存只存成功编译的 schema，不缓存失败；没有任何磁盘缓存。**
5. **归档环境漏装结构文件时**，默认 `validate_schema=True` 的 `verify()` 会在 `verifier.py:571` 直接抛出资源异常并中止，数学验证根本没有运行；但用 `validate_schema=False` 走同一条数学路径，同一批文档（含完整 XAdES 证书摘要校验）可以全部验证通过（已实测）。因此报告在缺少结构文件时**必须保留资源缺失的精确事实，并把数学通道作为独立结论另行给出**；至少也要把结构通道明确标为"未评估"，而不是记为"不合规"或"签名无效"。

---

## 1. 相关实现与结构文件清单

### 1.1 代码入口

| 职责 | 位置 |
|---|---|
| XSD 读取、解析、编译与进程级缓存 | `signxml/processor.py:22-28`（`get_schema`） |
| 类级 schema 列表、懒构建与线程锁 | `signxml/processor.py:31-42`（`XMLProcessor.schemas`） |
| 普通签章的 schema 入口声明 | `signxml/processor.py:77-78`（`XMLSignatureProcessor.schema_files = ["xmldsig1-schema.xsd"]`） |
| `verify()` 中调用结构校验的位置 | `signxml/verifier.py:570-571` |
| OR 级联校验循环 | `signxml/verifier.py:769-779`（`XMLVerifier.validate_schema`） |
| 主验证流水线（解析→结构→算法→证书→数学→摘要） | `signxml/verifier.py:417-720`（`XMLVerifier.verify`） |
| 绕过总开关后仍保留的两处结构检查 | `signxml/verifier.py:234-254`（`SignatureContext`）、`signxml/verifier.py:582-594`（`HMACOutputLength`） |
| XAdES schema 入口声明 | `signxml/xades/xades.py:97-99`（`XAdESProcessor.schema_files`） |
| XAdES 验证包装与 XAdES 语义校验 | `signxml/xades/xades.py:428-474`（`XAdESVerifier.verify`）、`349-426` |
| 异常体系 | `signxml/exceptions.py` |
| 打包数据清单 | `MANIFEST.in`、`signxml/__pyinstaller/hook-signxml.py`、`setup.cfg` |

### 1.2 随包 XSD 布局与依赖闭包

```
signxml/schemas/
├── __init__.py
├── xmldsig1-schema.xsd            # 普通签章唯一入口（targetNS ds: http://www.w3.org/2000/09/xmldsig#）
├── xmldsig-core-schema.xsd        # 被 xmldsig1 <include>；自身 <import> xmldsig-more-2026
├── xmldsig11-schema.xsd           # 被 xmldsig1 <import>（dsig11 命名空间，ECKeyValue 等）
└── xmldsig-more-2026.xsd          # 被 core <import>（2026/08 xmldsig-more，SignatureContextType）

signxml/xades/schemas/
├── __init__.py
├── XAdESv141.xsd                  # 尝试序 1：targetNS v1.4.1，<import> XAdES.xsd
├── XAdES.xsd                      # v1.3.2 基础 schema（2003 版元素集），<import> ../../schemas/xmldsig-core-schema.xsd
├── XAdES01903v141-201601.xsd      # 尝试序 2：targetNS v1.4.1；import core + XAdES01903v132-201601.xsd
├── XAdES01903v141-201506.xsd      # 尝试序 3：targetNS v1.4.1；import core + XAdES01903v132-201506.xsd
├── XAdES01903v132-201601.xsd      # v1.3.2 的 2016-01 版（含 SigningCertificateV2 等）
└── XAdES01903v132-201506.xsd      # v1.3.2 的 2015-06 版
```

关键事实：

- 所有 XSD 内的 `schemaLocation` **都是相对路径，没有任何 `schemaLocation="http://..."` 的远程引用**（已全量 grep 确认）。离线可用。
- XAdES 的传递依赖**跨两个包目录**：`signxml/xades/schemas/*.xsd` 用 `../../schemas/xmldsig-core-schema.xsd` 回指 `signxml/schemas/`。因此"XAdES 目录里文件齐全"不等于结构依赖闭包完整——两个 `schemas` 目录必须一起归档。
- `xmldsig-core-schema.xsd` 头部带一个引用 `http://www.w3.org/2001/XMLSchema.dtd` 的 `DOCTYPE`（内含内部实体子集）。实测默认解析路径下编译耗时为毫秒级、不产生网络等待，该 DTD 标识不构成运行时网络依赖。
- `XAdESProcessor._schema_dir`（`signxml/xades/xades.py:99`）计算了 XAdES schema 的文件系统目录，但**全仓库没有任何引用**，是遗留属性；实际加载一律走 `get_schema()` + `importlib.resources`，工具不应把 `_schema_dir` 当作定位依据。

---

## 2. 首次读取本地 XSD 的实际路径

`get_schema`（`signxml/processor.py:22-28`）：

```python
@lru_cache
def get_schema(schema_file: str) -> etree.XMLSchema:
    pkg_name = "signxml.xades.schemas" if schema_file.startswith("XAdES") else "signxml.schemas"
    pkg_resources = importlib.resources.files(pkg_name)
    with pkg_resources.joinpath(schema_file).open("r") as schema_fh:
        return etree.XMLSchema(etree.parse(schema_fh))
```

读取链条是：**文件名 → 按前缀选择包（`XAdES*` 归 `signxml.xades.schemas`，其余归 `signxml.schemas`）→ `importlib.resources` 定位包内资源 → 以文本文件句柄打开 → `lxml.etree.parse` 解析 XSD 文档 → `lxml.etree.XMLSchema(...)` 编译**。

实测确认的两个机制细节：

1. **相对 `schemaLocation` 能正确解析**。虽然传入的是文件句柄而非路径字符串，lxml 会采用句柄的 `name`（此处是绝对路径）作为解析文档的 base URI。实测 `etree.parse(...)` 后的 `docinfo.URL` 分别为
   `/…/signxml/xades/schemas/XAdES.xsd` 与 `/…/signxml/schemas/xmldsig1-schema.xsd`。
   因此 `include`/`import` 的相对路径按 XSD 自身所在目录解析，源码树、已安装 wheel（常规文件）、PyInstaller 解包目录（`_MEIPASS` 下保持同样的包内相对布局）均成立。
2. **编译期就会解析全部传递依赖**。若传递引用缺失，错误在 `XMLSchema(...)` 构造时以 `etree.XMLSchemaParseError` 抛出，而不是推迟到 `assertValid`。

---

## 3. 普通签章与 XAdES 的模式尝试顺序

### 3.1 普通签章：单入口、闭包内聚合

`XMLVerifier` 继承 `XMLSignatureProcessor`，`schema_files = ["xmldsig1-schema.xsd"]`（`processor.py:78`）。`validate_schema` 的循环只迭代这一个 schema（`verifier.py:771`）：

```
verify(data, validate_schema=True)
  └─ self.validate_schema(signature)            # verifier.py:571
       └─ for schema in self.schemas():         # 列表只有 1 个元素
            └─ schema.assertValid(signature)    # 组合 schema 已含 core/dsig11/more-2026
```

实测对 SignXML 默认产出（RSA-SHA256 + enveloped）的普通签名，`xmldsig1-schema.xsd` 独立校验 **PASS**。

注意：这个"一个 schema"是**逻辑入口**，编译出的 `XMLSchema` 是经 include/import 组合后的完整模式，ds 核心元素、dsig11 的 `ECKeyValue`/`DEREncodedKeyValue`、2026 草案的 `SignatureContext` 类型都在同一编译结果内可见。

### 3.2 XAdES：三入口 OR 级联

`XAdESVerifier(XAdESProcessor, XMLVerifier)` 没有重写 `validate_schema`，所以复用 `XMLVerifier.validate_schema`，但 `self.schemas()` 是类方法，`cls` 为 `XAdESVerifier`，解析到的 `schema_files` 是 `XAdESProcessor` 声明的有序列表（`xades.py:98`）：

| 尝试序 | 入口文件 | targetNamespace | 直接传递依赖 | 对 SignXML 自产 XAdES 的独立校验结果（实测） |
|---|---|---|---|---|
| 1 | `XAdESv141.xsd` | `http://uri.etsi.org/01903/v1.4.1#` | `XAdES.xsd`（v1.3.2 旧元素集）→ `../../schemas/xmldsig-core-schema.xsd` | **FAIL** |
| 2 | `XAdES01903v141-201601.xsd` | v1.4.1 | core + `XAdES01903v132-201601.xsd` | **PASS**（库实际在此返回） |
| 3 | `XAdES01903v141-201506.xsd` | v1.4.1 | core + `XAdES01903v132-201506.xsd` | 独立校验 **PASS**；正常流程不会执行到 |

第 1 个 schema 的实测错误原文（关键）：

```
Element '{http://uri.etsi.org/01903/v1.3.2#}SigningCertificateV2': This element is not expected.
Expected is one of ( {http://uri.etsi.org/01903/v1.3.2#}SigningCertificate,
{http://uri.etsi.org/01903/v1.3.2#}SignaturePolicyIdentifier,
{http://uri.etsi.org/01903/v1.3.2#}SignatureProductionPlace,
{http://uri.etsi.org/01903/v1.3.2#}SignerRole ).
```

原因链：SignXML 的 `XAdESSigner.add_signing_certificate`（`signxml/xades/xades.py:213-261`）**默认总是写入 `xades:SigningCertificateV2`，且使用的是 v1.3.2 命名空间前缀**（`util.namespaces.xades = http://uri.etsi.org/01903/v1.3.2#`，`util/__init__.py:45`）；而尝试序 1 链式引入的 `XAdES.xsd` 是 2003 版 v1.3.2 模式，其 `SignedSignatureProperties` 只承认四个旧子元素，没有 `SigningCertificateV2`。201601/201506 版的 v1.3.2 模式才声明该元素，所以尝试序 2 接受。

这意味着该顺序是一个**面向真实世界 XAdES 方言/年代的兼容性级联**，而不是"从最严格到最宽松"或"按文档命名空间精确匹配"的选择器：

- 判定规则是 `validate_schema` 的 OR 语义（`verifier.py:769-779`）：**按序尝试，任一 schema `assertValid` 通过即 `return`；全部失败才重抛最后一个 `DocumentInvalid`**。
- 因此一次成功的 XAdES 校验**不会告诉调用方是哪个 schema 接受的**；而一次失败时，**前两个 schema 的错误被丢弃**，报告里只剩最后一个（201506）的错误对象。
- 实测：把签名中的 `ds:SignedInfo` 删除（语法违规）后，三个 schema 全部 FAIL，各自 `error_log` 均为 `SignatureValue` 顺序错误；`validate_schema` 重抛的是第 3 个 schema 的 `DocumentInvalid`；经 `XAdESVerifier().verify(...)` 传播的也是这个**裸 `DocumentInvalid`**。

### 3.3 结构校验在 verify 流水线中的时序

`XMLVerifier.verify` 的阶段顺序（`verifier.py`）：

1. `get_root(data)` 解析输入（`:563`）：默认 parser `resolve_entities=False`；DTD/实体显式拒绝（`processor.py:55-58` → `InvalidInput`）。XML 不 well-formed 时是裸 `lxml.etree.XMLSyntaxError`。
2. `_reject_manifests(root)`（`:564`）→ `InvalidInput`。
3. `_get_signature(root)` 定位 `ds:Signature`（`:565`）；找不到由 `_find(require=True)` 抛 `InvalidInput`（`processor.py:121-122`）。
4. 把签名子树序列化再解析为独立副本 `signature`（`:568`）。
5. **`validate_schema(signature)`（`:570-571`，默认 `validate_schema=True`）——结构通道总闸。**
6. 之后才读取 `SignedInfo`、算法枚举并做配置白名单检查（`:573-581`）、`SignatureContext`/`HMACOutputLength` 专项检查（`:581-594`）、base64 解码 `SignatureValue`（`:595`）、规范化 SignedInfo（`:599-601`）。
7. 证书链校验（`:603-656`）与 **SignedInfo 签名数学验证**（`:658-698`）。
8. 逐 Reference 解析、变换、**摘要比对**（`:702-710` → `_verify_reference`，`722-767`，摘要失败在 `:750-751` 抛 `InvalidDigest`）。
9. Reference 数量断言（`:712-714`）。
10. XAdES 包装器在 `super().verify()` 成功后，才做 `SignedProperties` 定位与证书摘要/策略等 XAdES 语义校验（`xades.py:455-471`、`375-426`）。

**边界含义**：结构闸位于所有密码学步骤之前。单次 `verify()` 调用中，结构不合规（`DocumentInvalid`）与数学失败（`InvalidSignature` 家族）天然是先后互斥的首个抛出点；库没有把两者包装进同一个异常。但如果工具希望**同时**取得两类事实（例如归档报告要求"结构与数学各出一条结论"），或在 XSD 资源缺失时仍要数学结论，就不能只依赖一次默认 `verify()`，而要分通道执行（见第 6 节）。

### 3.4 `validate_schema=False` 并未关闭全部结构检查

即使总开关关闭，以下与结构/词法相关的检查仍然执行：

- **`HMACOutputLength`**（`verifier.py:582-594`）：只要签名方法下存在该元素，就调用 `self.validate_schema(signature_method)` 做 XSD 整数语法/基数校验，并把 `etree.DocumentInvalid` 转译为 `InvalidInput("Invalid HMACOutputLength")`（`:585-588`）；随后强制长度等于哈希输出位数，截断 HMAC 不支持。
- **ML-DSA `SignatureContext`**（`verifier.py:234-254`）：对该元素直接调用 `get_schema("xmldsig-more-2026.xsd").assertValid(element)`（`:243`），把 `(etree.DocumentInvalid, ValueError)` 转译为 `InvalidInput("Invalid SignatureContext")`（`:246-247`）。注意这里的 `except` 不捕获资源异常——若 `xmldsig-more-2026.xsd` 缺失，`FileNotFoundError` 会原样逃逸。
- 解析期 DTD/实体拒绝、Manifest 拒绝等属于输入安全策略，与 schema 开关无关。

测试侧也明确承认"结构不合规"与"密码学有效"可以并存：`test/test.py:2094-2095` 对所有文件名含 `nonconformant` 的 XAdES 夹具统一传 `validate_schema=False` 后仍要求验签成功；`test/test.py:2067-2075` 的损坏条件表把 `altered`/`newlines` 归为 `InvalidSignature`、`cert-v2-wrong-digest`/`wrong-sign-cert-digest` 归为 `InvalidDigest`、`corrupted-cert` 归为 `etree.DocumentInvalid`（并标注 `# FIXME - flaky validation`）——同一类"证书损坏"事实，依损坏形态可能在结构闸或语义/数学闸被不同异常捕获，这正是报告必须分通道、保留原始异常类型的原因。

---

## 4. 缓存归属：三层缓存的键、作用域与失效语义

### 4.1 第一层：`get_schema` 的 `lru_cache`（进程级、按文件名）

- 装饰器 `@lru_cache`（`processor.py:22`），`maxsize=128`。缓存键是**裸文件名字符串**；包归属由函数体内的 `"XAdES"` 前缀规则决定，不进入缓存键（当前文件名集合下不存在跨包同名冲突）。
- 缓存值是编译完成的 `lxml.etree.XMLSchema` 对象，**跨所有 `XMLVerifier`/`XAdESVerifier` 实例、跨普通与 XAdES 流程共享**。实测顺序编译 4 个文件后 `cache_info()` 为 `CacheInfo(hits=0, misses=4, maxsize=128, currsize=4)`，且 `XAdESVerifier.schemas()[0] is get_schema("XAdESv141.xsd")` 为 `True`。
- **只缓存成功返回**：文件打开失败（`FileNotFoundError`）、XSD XML 解析失败（`etree.XMLSyntaxError`）、schema 编译失败（`etree.XMLSchemaParseError`）都不会写入缓存；后续调用会重新读盘/编译。不存在负缓存。
- 缓存生命周期 = 进程；离线工具每次启动新进程都要完成一次首次读取与编译（本机实测每个入口编译约 2–6 ms 量级，传递依赖一并编译）。批量归档核验应在同一进程内复用验证器类。

### 4.2 第二层：`XMLProcessor._schemas` 类级列表（每具体子类一份、锁保护、懒构建）

`XMLProcessor` 定义类属性 `_schemas: ClassVar[list[Any]] = []` 与 `_schemas_lock = threading.Lock()`（`processor.py:32-33`），`schemas()` 类方法（`37-42`）：

```python
@classmethod
def schemas(cls):
    with cls._schemas_lock:
        if "_schemas" not in cls.__dict__:
            cls._schemas = [get_schema(schema_file) for schema_file in cls.schema_files]
    return cls._schemas
```

归属与作用域要点（均有测试钉住，`test/test.py:408-446`）：

- **按具体类分别拥有列表**。判断条件是 `"_schemas" not in cls.__dict__`（检查子类自身字典而非继承属性），所以 `XMLVerifier` 与 `XAdESVerifier` 第一次调用时各自构建并在自己的 `__dict__` 中设置 `_schemas`，两份 list **不是同一对象**（实测 `XMLVerifier.schemas() is not XMLSignatureProcessor.schemas()`；`test_schema_cache_is_scoped_to_processor_subclasses` 双向验证两个顺序）。`XMLSigner`/`XAdESSigner` 若调用 `schemas()` 也会各自获得一份（当前签名流程不调用 schema 校验，故生产中实际只填充两个 Verifier 类）。
- 列表内容的 `XMLSchema` 对象仍来自第一层缓存，所以**列表不同、编译对象共享**。
- 锁是定义在 `XMLProcessor` 上的同一把 `threading.Lock`，所有子类共用；"检查—构建—赋值"在锁内完成。`test_schema_cache_is_thread_safe_on_first_access` 用 8 线程 + 注入慢 `get_schema` 验证：只有一个线程执行构建，8 个调用得到同一 list，文件顺序与 `schema_files` 完全一致。
- **构建是 eager 列表推导**：按 `schema_files` 顺序逐个 `get_schema`，任一文件抛异常，整个推导失败，`cls._schemas = ...` 赋值不发生；该子类字典里仍没有 `_schemas`，下一次 `schemas()` 会重新尝试（配合第一层无失败缓存，即每次验签都会重新经历资源故障）。成功后列表永久复用，不再读 XSD 文件。

### 4.3 第三层：libxml2 的 include/import 解析（编译对象内部）

- XSD 文本中的 `<include>/<import>` 由 libxml2 在 `XMLSchema` 编译期间按 base URI（= 句柄 `name` 的绝对路径）解析并编译进组合模式；这些传递 XSD **不经过 `get_schema` 的 lru_cache**，其生命周期绑定在所属 `XMLSchema` 对象上。
- 因此缓存归属是"**入口编译对象归 L1/L2 共享；传递模式文档归各编译对象内部**"。这也解释了为什么删掉 `signxml/schemas/` 后，XAdES 三个入口中**第一个**在编译期就因传递依赖缺失而失败，`validate_schema` 的文档级 OR 循环根本还没开始。

### 4.4 打包/冻结环境下的缓存与资源归属

- 源码分发包：`MANIFEST.in` 显式 `include signxml/schemas/*.xsd` 与 `include signxml/xades/schemas/*.xsd`——sdist 不会漏。
- PyInstaller：仓库自带 hook（`signxml/__pyinstaller/hook-signxml.py`）执行 `collect_data_files("signxml", excludes=["__pyinstaller"])`，会把两个 `schemas` 目录的 XSD 按包内相对结构收入冻结包；`setup.cfg` 还通过 `pyinstaller40` 入口点注册了 hook 目录（`signxml/__pyinstaller/__init__.py` 的 `get_hook_dirs`）。
- 运行时 `importlib.resources.files("signxml.schemas")` / `files("signxml.xades.schemas")` 在冻结环境指向 bundle 内对应目录；由于相对布局保持，跨目录 `../../schemas/` 引用仍然有效。
- **缓存不跨进程、不跨容器、不写入归档**；"首次读取"的事实只在每个进程的第一次验签时发生。归档工具若以子进程/容器逐件核验，每件（或每进程首批）都要承担一次 XSD 读取与编译，且资源缺失会在每个进程重复暴露——报告聚合时应按"环境/部署"维度去重记录，而不是把每件文档都记成一次独立的结构失败。

---

## 5. 错误边界：异常类型、阶段与报告通道映射

### 5.1 阶段—异常—通道总表

| # | 阶段（`verifier.py` 除注明外） | 失败触发 | 实际抛出类型 | 是否 `SignXMLException` | 报告通道归类 |
|---|---|---|---|---|---|
| 1 | XML 解析 `get_root` `:563` | XML 不 well-formed | `lxml.etree.XMLSyntaxError` | 否（lxml） | 输入损坏（既非结构合规判定也非数学） |
| 2 | 解析期安全检查 `processor.py:55-58` | 含 DTD/实体 | `InvalidInput` | 是（兼 `ValueError`） | 输入/策略拒绝 |
| 3 | Manifest 拒绝 `:564`、`processor.py:333-335` | 出现 `ds:Manifest` | `InvalidInput` | 是 | 输入/策略拒绝 |
| 4 | 定位 Signature `:565` | 找不到 `ds:Signature` | `InvalidInput` | 是 | 输入形态不符（可并入结构通道的"无法定位"证据） |
| 5 | **schema 列表构建** `processor.py:41` → `:27-28` | XSD 入口/传递文件缺失 | 内置 `FileNotFoundError` | **否** | **结构资源：缺失** |
| 5b | 同上 | XSD 非法 XML / 模式语义非法 / 传递 QName 无法解析 | `etree.XMLSyntaxError` / `etree.XMLSchemaParseError` | 否（lxml `LxmlError`） | **结构资源：损坏/不完整** |
| 6 | **文档 schema 校验** `:571` → `:773` | Signature 树不符合任一入口模式 | `etree.DocumentInvalid`（OR 循环重抛最后一个） | **否（裸 lxml）** | **结构符合性：不合规** |
| 7 | 算法标识解析 `:575,579` | 未知 Algorithm URI | 内置 `ValueError`（枚举构造） | 否（裸 `ValueError`） | 输入/算法不支持 |
| 8 | 算法白名单 `:580` → `:409-415` | 配置禁止的算法 | `InvalidInput` | 是 | 策略拒绝 |
| 9 | SignatureContext 专项 `:243-247` | 类型/编码非法 | `InvalidInput("Invalid SignatureContext")`（包装 `DocumentInvalid`/`ValueError`） | 是 | 结构（残余检查，已转译） |
| 10 | HMACOutputLength 专项 `:585-594` | 整数语法/基数错、非 HMAC、长度非全长 | `InvalidInput` | 是 | 结构/策略（已转译） |
| 11 | 证书加载/链验证 `:629-641`、`util.py:294-301` | 证书解析失败、链不受信 | 裸 `ValueError` / `InvalidCertificate` | `InvalidCertificate` 是 `InvalidSignature` 子类 | 信任通道 |
| 12 | 证书有效期/CN `:650-656`、`:358-380` | 过期/未生效、CN 不符 | `InvalidCertificate` / `InvalidSignature` | 是 | 信任/数学身份 |
| 13 | **SignedInfo 数学验证（X509 路径）** `:658-667` | 签名值与规范化 SignedInfo 不匹配 | `signxml.InvalidSignature("Signature verification failed: …")`（包装 `cryptography.exceptions.InvalidSignature`） | 是 | **签名数学：失败** |
| 14 | KeyValue 与证书一致性 `:669-674`、`:382-407` | 两种密钥材料冲突 | `InvalidInput` | 是 | 密钥材料歧义（安全） |
| 15 | HMAC 数学 `:675-686` | 缺密钥 / HMAC 不匹配 | `InvalidInput` / `InvalidSignature("Signature mismatch (HMAC)")` | 是 | **签名数学：失败** |
| 16 | 裸 KeyValue/DER 路径数学 `:687-698` | RSA/ECDSA/DSA 验签不匹配 | **裸 `cryptography.exceptions.InvalidSignature`**（调用处未包装；仅 ML-DSA 分支在 `:178-181` 包成 `signxml.InvalidSignature`） | 视捕获类型而定 | **签名数学：失败** |
| 17 | Reference 解析/变换 `:736-746`、`processor.py:164-188` | URI 无法解析、外部解析器未配置、不支持变换 | `InvalidInput` | 是 | 引用/变换处理失败 |
| 18 | **Reference 摘要比对** `:750-751` | 摘要不一致（含载荷被篡改） | `InvalidDigest`（`InvalidSignature` 子类） | 是 | **签名数学：摘要失败** |
| 19 | Reference 数量 `:712-714` | 数量与 `expect_references` 不符 | `InvalidSignature` | 是 | 结构预期/数学覆盖范围 |
| 20 | XAdES 语义 `xades.py:355-394, 396-417, 456-471` | 缺证书元素、证书摘要不符、策略不符、无 SignedProperties | `InvalidInput` / `InvalidDigest` | 是 | XAdES 属性通道（摘要属数学） |

### 5.2 两个必须注意的边界缺口（报告工具侧应兜底）

1. **结构异常不在 `SignXMLException` 体系内**。`etree.DocumentInvalid`、`etree.XMLSchemaParseError`、`etree.XMLSyntaxError` 都继承自 `lxml.etree.LxmlError`；`FileNotFoundError` 是内置 `OSError`。任何只 `except SignXMLException` 的离线工具都会让这些异常以 traceback 形式穿透，报告拿不到结构化结论。工具应在验签边界分别捕获 `etree.DocumentInvalid`（文档不合规）、`(FileNotFoundError, etree.XMLSchemaParseError, etree.XMLSyntaxError)`（资源问题）与 `SignXMLException`（库内判定）。
2. **裸 KeyValue 路径的数学异常类型不统一**（表中第 16 行）。`signxml.exceptions.InvalidSignature` 同时继承 `cryptography.exceptions.InvalidSignature` 与 `SignXMLException`（`exceptions.py:14-17`），所以捕获 `cryptography.exceptions.InvalidSignature` 可以覆盖所有数学失败，但反过来只捕获 `signxml.InvalidSignature` 会漏掉 `XMLVerifier.verify(..., require_x509=False)` 且签名只带 `KeyValue`/`DEREncodedKeyValue` 时 RSA/ECDSA/DSA 的原始加密库异常。报告分类器应以 `cryptography.exceptions.InvalidSignature` + `signxml.InvalidDigest/InvalidCertificate` 共同作为"数学/信任失败"判定。

### 5.3 实测的通道分离样例（同一套密钥与文档）

| 注入情形 | schema 通道（默认顺序） | 实际抛出/结论 | 数学通道（`validate_schema=False` 或异常位置） |
|---|---|---|---|
| 正常普通签名 | `xmldsig1` PASS | 验签成功 | PASS |
| 正常 XAdES 签名 | 尝试 1 FAIL（V2 元素）→ 尝试 2 PASS | 验签成功，3 个结果（含 `XAdESVerifyResult`） | PASS（含 SigningCertificateV2 摘要） |
| 删除 `ds:SignedInfo` | 三个 XAdES schema 全 FAIL | 裸 `DocumentInvalid`（最后一个 schema 的错误） | 未执行（结构闸先中止） |
| 仅删除 `xades:QualifyingProperties`（保留空 `ds:Object`） | 全部 PASS（`ds:Object` 可选、内容 `any` lax） | 越过结构闸 | 随后在 Reference 解析处 `InvalidInput: Unable to resolve reference URI: #…SignedProperties`——**schema 不校验 ID 引用完整性与 XAdES 必备性，这些由库逻辑/XAdES 包装器负责** |
| 翻转 `SignatureValue` 中一个合法 base64 字符（等长、字母表内） | PASS（base64Binary 词法仍合法） | — | `signxml.InvalidSignature: Signature verification failed: …` |
| 篡改 `SignedProperties` 内证书摘要 | schema 可过 | — | XAdES `_verify_cert_digest` → `InvalidDigest: Digest mismatch for certificate digest` |
| **移除全部 XSD 文件** | 列表构建即失败 | 裸 `FileNotFoundError`（期望路径被带出） | `validate_schema=False`：普通与 XAdES 均 **PASS** |
| **仅移除 `signxml/schemas/`，保留 XAdES 目录** | XAdES 尝试 1 编译失败 | 裸 `XMLSchemaParseError`（`ds:DigestMethod` QName 无法解析，line 64） | `validate_schema=False`：XAdES **PASS** |

---

## 6. 归档环境缺少结构文件时，报告应保留什么事实

### 6.1 缺失形态的实测证据（用包副本模拟归档漏装）

为避免污染工作树，实验在临时目录复制 `signxml` 包后删除 XSD 运行，结论如下：

**形态 A：两个 schema 目录的 XSD 全部缺失（只剩 `__init__.py`）。**

- 直接 `get_schema("xmldsig1-schema.xsd")` 与默认 `verify()` 均抛出：

  ```
  FileNotFoundError: [Errno 2] No such file or directory:
  '…/.task-probe/env-all/signxml/schemas/xmldsig1-schema.xsd'
  ```

  调用栈固定为 `run → XMLVerifier.verify (verifier.py:571) → validate_schema (verifier.py:771) → XMLProcessor.schemas (processor.py:41) → get_schema (processor.py:27) → pathlib open`。异常**不是** `SignXMLException`，也**不是** lxml 错误；`FileNotFoundError.filename` 直接给出期望的结构文件绝对路径。
- XAdES 默认验证同样在第一个入口 `XAdESv141.xsd` 的打开处 `FileNotFoundError`（栈经 `xades.py:455 → verifier.py:571`）。
- 同一签名文档以 `validate_schema=False` 验证：普通签名返回 `VerifyResult`；XAdES 返回 3 个结果且 `XAdESVerifyResult.signed_properties` 完成证书摘要校验——**密码学与 XAdES 语义全部成立**。

**形态 B：XAdES 目录在、但 `signxml/schemas/` 整个缺失（跨目录依赖断裂）。**

- 普通验证：`FileNotFoundError: …/signxml/schemas/xmldsig1-schema.xsd`（入口本身在缺失目录）。
- XAdES 验证：第一个入口文件 `XAdESv141.xsd` 能打开，但编译其依赖链时抛出：

  ```
  lxml.etree.XMLSchemaParseError: Element '{http://www.w3.org/2001/XMLSchema}element',
  attribute 'ref': The QName value '{http://www.w3.org/2000/09/xmldsig#}DigestMethod'
  does not resolve to a(n) element declaration., line 64
  ```

  即 `XAdES.xsd` 中 `ref="ds:DigestMethod"` 依赖的 `../../schemas/xmldsig-core-schema.xsd` 未加载。此时失败发生在 **L2 列表的 eager 构建阶段**，三入口 OR 循环尚未开始，报告里不会有任何 `assertValid` 级别的"文档不合规"错误。

**形态 C：XSD 文件存在但内容损坏/被截断。**

- 非法 XML（截断）→ `etree.XMLSyntaxError`（`etree.parse` 阶段）。
-  well-formed 但不符合 XML Schema 语法（实测写入 `<schema …><not-a-real-xsd-element/></schema>`）→ `etree.XMLSchemaParseError: … The content is not valid. Expected is ((include|import|redefine|annotation)*, …)`。

### 6.2 报告必须采用的三态模型

结构通道的结论枚举应为：

- `conformant`：至少一个声明顺序内的 schema 对签名子树 `assertValid` 通过（并记录**实际通过的是第几个/哪个文件**——库自身不返回该信息，工具需自行记录）。
- `non_conformant`：所有可编译的入口都完成了 `assertValid` 且全部 `DocumentInvalid`；报告保留**每个** schema 的错误，而不仅是库重抛的最后一个。
- `not_evaluable_resource_error`：schema 资源无法读取或编译（形态 A/B/C）。**这是归档环境缺结构文件时的正确状态**——它表示"结构符合性证据缺失"，与文档本身是否合规无关，更与签名数学有效性无关。

数学通道独立枚举：`verified` / `crypto_failed`（签名/摘要/证书/XAdES 属性各子类）/ `not_run`。当结构通道为 `not_evaluable_resource_error` 时，工具应主动以 `validate_schema=False` 跑数学通道并记录其结论；若工具策略是资源缺失即终止，则数学通道必须显式写 `not_run` 并注明原因，**严禁留空或默认为通过/失败**。

### 6.3 缺少结构文件时报告应保留的事实清单

1. **环境与版本事实**：SignXML 版本/commit、Python 与 lxml/cryptography 版本、运行形态（源码树 / wheel 安装 / PyInstaller 冻结 `_MEIPASS` / 容器）、进程工作目录、报告生成时间与核验时间配置。
2. **资源身份与期望位置**：失败的 `schema_file` 名、按前缀归属的包（`signxml.schemas` 或 `signxml.xades.schemas`）、异常携带的期望路径（`FileNotFoundError.filename` 或 `importlib.resources` Traversable 路径）、该文件在 `schema_files` 中的**尝试序号与总条数**（如 XAdES `attempt 1/3: XAdESv141.xsd`）。
3. **故障阶段与异常分类**：明确区分"XSD 文件打开失败 / XSD XML 解析失败 / XSD 编译失败（含传递依赖）/ 文档校验失败"；记录异常的完整类型名与消息、完整调用栈中属于 signxml 的帧（`processor.py:27/28/41`、`verifier.py:571/771`、`xades.py:455`）。
4. **依赖闭包断裂点**：若是 `XMLSchemaParseError` 的 QName/schemaLocation 解析失败，保留断裂的相对引用原文（如 `../../schemas/xmldsig-core-schema.xsd`）、报错的 XSD 与行号（如 `XAdES.xsd:64` 的 `ref="ds:DigestMethod"`）、以及解析 base URI（`docinfo.URL` 等价物）。这能直接区分"只缺 XAdES 目录"与"两个 schemas 目录之一未归档"。
5. **缓存状态**（诊断字段）：L1 `get_schema.cache_info()`（miss/ hit/currsize）、该具体验证器类 `__dict__` 中是否已存在 `_schemas`、是否为进程首次读取。说明失败不缓存、每进程首次必现、批量场景按环境去重。
6. **被核验文档的独立事实**（这些在结构闸之前/之外即可确立，且不受 XSD 缺失影响）：输入字节数与哈希（SHA-256）、XML 是否 well-formed、是否含 DTD/实体/Manifest、定位到的 `ds:Signature` 的 `Id` 与位置（XPath）、`SignatureMethod`/`DigestMethod`/C14n 算法 URI 及其是否在配置白名单内、签名者证书主题/序列号/有效期。
7. **数学通道的独立结论与证据**：以 `validate_schema=False` 得到的 `VerifyResult`/`XAdESVerifyResult` 事实——SignedInfo 签名是否通过、每个 Reference 的 URI 与摘要比对结果、证书链验证结果（含 CA 来源 `ca_pem_file`/cert_resolver）、XAdES `SigningCertificate(V2)` 摘要与策略校验结果；失败时保留原始异常类型（注意第 5.2 节的裸 `cryptography.InvalidSignature` 缺口）与消息。
8. **因果边界声明**：报告中显式写明类似"结构校验因归档缺少 XSD 资源未执行；本报告的密码学结论基于 `validate_schema=False` 的独立验证，不代表结构符合 ETSI/W3C schema"。两条通道的结论在版式与数据模型上并列，不生成覆盖二者的单一布尔判定；如必须给总评，应使用三值聚合（如 `crypto=verified + structural=not_evaluable` → `REVIEW_REQUIRED_STRUCTURAL_EVIDENCE_MISSING`），而不是 `INVALID`。

### 6.4 参考实现：双通道记录器（供离线工具集成）

以下片段是基于上述已验证 API 的报告器骨架（不是对库的修改）。它逐 schema 记录尝试证据，再以关闭总闸的方式独立跑数学通道：

```python
import hashlib
from datetime import datetime, timezone

from lxml import etree
import cryptography.exceptions

from signxml import XMLVerifier
from signxml.xades import XAdESVerifier
from signxml.processor import get_schema
from signxml.util import namespaces
from signxml.exceptions import SignXMLException, InvalidInput


def record_schema_channel(verifier, signature_element):
    """按 verifier 所属类的 schema_files 顺序逐入口记录；不使用会吞掉中间错误的 validate_schema。"""
    attempts = []
    for index, filename in enumerate(type(verifier).schema_files, start=1):
        rec = {
            "attempt": index,
            "total": len(type(verifier).schema_files),
            "schema_file": filename,
            "package": "signxml.xades.schemas" if filename.startswith("XAdES") else "signxml.schemas",
        }
        try:
            schema = get_schema(filename)  # L1 lru_cache；资源/编译错误在此抛出
        except (FileNotFoundError, etree.XMLSchemaParseError, etree.XMLSyntaxError) as exc:
            rec.update(status="resource_error", error_type=type(exc).__name__, error=str(exc))
            attempts.append(rec)
            continue
        try:
            schema.assertValid(signature_element)
            rec.update(status="pass")  # 记录实际接受文档的入口——库的 validate_schema 不返回此信息
        except etree.DocumentInvalid as exc:
            rec.update(
                status="fail",
                errors=[
                    {"line": e.line, "column": e.column, "message": e.message}
                    for e in exc.error_log
                ],
            )
        attempts.append(rec)

    if any(a["status"] == "resource_error" for a in attempts):
        channel_status = "not_evaluable_resource_error"
    elif any(a["status"] == "pass" for a in attempts):
        channel_status = "conformant"          # OR 语义：至少一个入口接受
    else:
        channel_status = "non_conformant"
    return {"status": channel_status, "attempts": attempts,
            "cache_info": get_schema.cache_info()._asdict()}


def classify_crypto_error(exc):
    # signxml.InvalidSignature 是 cryptography.exceptions.InvalidSignature 的子类；
    # 裸 KeyValue 路径可能直接抛出 cryptography 基类异常。
    if isinstance(exc, SignXMLException):
        return type(exc).__name__, str(exc)
    if isinstance(exc, cryptography.exceptions.InvalidSignature):
        return "cryptography.exceptions.InvalidSignature", str(exc) or "signature mismatch"
    return type(exc).__name__, str(exc)


def verify_offline_document(data: bytes, *, xades: bool = False, **verify_kwargs):
    verifier = XAdESVerifier() if xades else XMLVerifier()
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "structural": {},
        "crypto": {"status": "not_run"},
    }

    # --- 通道 A：结构（自行解析并定位签名副本；不依赖 verify() 才初始化的 self.config）---
    try:
        root = verifier.get_root(data)
        ds_signature_tag = f"{{{namespaces.ds}}}Signature"
        if root.tag == ds_signature_tag:
            signature_ref = root  # enveloping：Signature 即根
        else:
            # 默认等价于 SignatureConfiguration.location=".//"；工具若配置了自定义 location，
            # 应在此使用同样的 XPath（或先调用一次 verify 让 verifier.config 就位后改用 _get_signature）。
            signature_ref = root.find(".//ds:Signature", namespaces=namespaces)
        if signature_ref is None:
            raise InvalidInput("No ds:Signature element found in input")
        signature = verifier._fromstring(verifier._tostring(signature_ref))
        report["structural"] = record_schema_channel(verifier, signature)
        report["signature_id"] = signature.get("Id")
    except etree.XMLSyntaxError as exc:
        report["structural"] = {"status": "input_unparseable", "error_type": "XMLSyntaxError", "error": str(exc)}
        # 输入无法解析时数学通道同样无法进行
        report["crypto"] = {"status": "not_run", "reason": "XML parse failed"}
        return report
    except Exception as exc:  # 定位/安全检查等输入层问题
        report["structural"] = {"status": "input_rejected", "error_type": type(exc).__name__, "error": str(exc)}

    # --- 通道 B：数学与语义（关闭库的总 schema 闸；残余专项检查仍在）---
    crypto_kwargs = dict(verify_kwargs)
    crypto_kwargs["validate_schema"] = False
    try:
        results = verifier.verify(data, **crypto_kwargs)
        report["crypto"] = {"status": "verified", "results": len(results) if isinstance(results, list) else 1}
    except Exception as exc:
        etype, emsg = classify_crypto_error(exc)
        report["crypto"] = {"status": "failed", "error_type": etype, "error": emsg}
    return report
```

使用要点：

- 若工具希望严格复刻库的默认行为，也可以直接 `verifier.verify(data, validate_schema=True)`，在边界按第 5.1 表分类捕获；但这样拿不到逐 schema 尝试证据，且 XAdES 只保留最后一个 `DocumentInvalid`。
- 双跑会重复一次解析与规范化，开销主要在密码学（验签本身），schema 编译因 L1/L2 缓存只在进程首次发生；批量场景建议复用同一个 `verifier` 类（缓存类级列表），报告器中的 `record_schema_channel` 直接调用 `get_schema` 也享受 L1。
- 报告落盘时建议同时保存原始异常的 `traceback` 与 lxml `error_log` 全文（归档复盘需要），但面向用户的结论区只使用第 6.2 的三态枚举。

### 6.5 归档/离线环境的结构文件核对清单

1. 归档制品中必须同时存在两个目录的全部 XSD：`signxml/schemas/`（4 个 `.xsd`）与 `signxml/xades/schemas/`（6 个 `.xsd`），并保留 `../../schemas/` 相对布局；不要只打包 `.py` 或只保留 XAdES 目录。
2. 源码归档用 sdist（`MANIFEST.in` 已覆盖）；wheel 安装后在目标环境实际列出 `signxml/schemas/*.xsd`、`signxml/xades/schemas/*.xsd`；PyInstaller 构建确认 hook 的 `collect_data_files("signxml")` 生效（或手动 `--add-data` 两个 schemas 目录），并在冻结产物中检查 `_MEIPASS/signxml/...` 路径。
3. 离线环境不需要网络：所有 `schemaLocation` 均为相对路径；不要在核验时启用会触发远程 DTD/实体解析的自定义 parser（SignXML 默认 parser 已 `resolve_entities=False` 并拒绝 DTD/实体）。
4. 部署冒烟：在归档环境用一份已知良好的普通签名与一份 XAdES 签名各跑一次"结构通道记录器"，确认普通通道 `conformant`（attempt 1 pass）、XAdES 通道记录到 `attempt 1 fail / attempt 2 pass`；若出现 `not_evaluable_resource_error`，按 6.3 的路径与依赖断裂点修复打包后重跑。
5. 报告模板中为"结构证据缺失但数学通过"预留独立结论位与人工复核标记，不得自动改判签名无效。

---

## 7. 一句话总结

SignXML 的结构校验是**位于密码学之前、按类配置的有序 OR 级联**（普通签章 1 入口；XAdES 3 入口且库自产签名固定在第 2 入口通过），其编译产物经 **`get_schema` 进程级 `lru_cache` 与每验证器类一份的锁保护列表**两层共享，传递依赖由 libxml2 按包内相对 base URI 解析；文档不合规表现为裸 `etree.DocumentInvalid`，数学失败表现为 `InvalidSignature` 家族（另有裸 cryptography 异常的边界缺口），而归档缺 XSD 表现为 `FileNotFoundError`/`XMLSchemaParseError` 的**资源故障态**。离线验签报告必须把"结构符合性（含逐 schema 尝试证据）"与"签名数学"作为两条独立通道呈现，并在结构资源缺失时保留期望路径、尝试序号、异常阶段、跨目录依赖断裂点与缓存状态等事实，同时独立给出（或显式标注未执行的）数学结论——资源缺失永远不能被写成"结构不合规"或"签名无效"。
