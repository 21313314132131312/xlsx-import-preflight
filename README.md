# XLSX Import Preflight | XLSX 导入预检

A narrow read-only Python CLI to flag two XML attribute constructs reproduced as import errors in openpyxl 3.1.5: unqualified `dataValidation/@id` and `sheetView/@showZeroes`. Namespaced variants are marked for review, not treated as the same failure. Valid `showZeros` is not flagged. No extra runtime package, no file modification or upload. Python 3.12/Linux tested.

Download [xlsx_preflight.py](./xlsx_preflight.py) using **Download raw file**, then run locally:

```sh
python -B xlsx_preflight.py workbook.xlsx
```

Exit 0 / `clear`: no targeted flags; 1 / `known-risk` or `review`: investigate the reported attributes; 2 / `rejected`: unsupported, malformed or out-of-bounds input. The report gives worksheet index, XML part and line/column, not cell text, formulas or worksheet names. Filename and SHA-256 may still be sensitive: check before sharing. Keep the original file and investigate with your import-tool maintainer; no automatic edits.

**中文：** 针对实际复现的两个 openpyxl 3.1.5 导入异常的本地只读预检，不是通用 XLSX 验证器或修复工具。仅支持部分规范路径的 transitional OOXML；拒绝外链、宏与超限等结构。输入 ≤16 MiB、单成员 ≤4 MiB、总展开 ≤32 MiB、最多512成员。输出 clear 不等于兼容、安全或完整。仅合成文件上实测；Windows、Excel/WPS、真实客户文件及其他 openpyxl 版本未验证。

**Evidence:** independent synthetic CLI 55/55, Python-level IO audit 6/6, openpyxl normal and read-only full row traversal 7 valid cases and 5 reproduced failures. No malicious-file safety or complete syscall claim.
