# GHSA-xgmw-vgg5-rr4v — .NET QUIC路径更新释放后重用

> 开源,可源码审计复现

| 项目 | 值 |
|---|---|
| 优先级 | P0 立即处置 |
| 复现价值 | 值得 |
| 组件类别 | ERP/业务系统 |
| 漏洞类型 | 释放后重用(UAF) |
| CVSS | 9.8(CRITICAL) |
| EPSS | 未知 |
| 利用难度 | 低(远程·免认证) |
| 披露日期 | 2026-12-11 |

## 一句话摘要

远程攻击者构造QUIC路径更新触发接收路径引用计数错误，造成内存破坏，可能导致代码执行

## 漏洞原理

**官方描述(NVD 原文)**:

> ## Executive summary Microsoft is releasing this security advisory to provide information about a vulnerability in .NET. This advisory provides guidance on updating affected applications and components. A vulnerability in MsQuic receive-path reference handling during path updates affects .NET QUIC support on Windows. ## Announcement Announcement for this issue can be found at https://github.com/dotnet/announcements/issues/535 ## CVSS Details - **Version:** 3.1 - **Severity:** Critical - **Score:** 9.8 (base score) - **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C` - **Weakness:** CWE-416 (Use After Free) ## Affected Platforms - **Platforms:** Windows - **Architectures:** x86, x64, Arm64 ## <a name="affected-packages"></a>Affected Packages The tables list affected version ranges and patched versions when available. Runtime packages and the MsQuic package are listed separately. ### .NET 10.0 - affected runtime packages Package | Affected version | Patched version --- | --- | --- [Microsoft.NETCore.App.Runtime.win-arm64](https://www.nuget.org/packages/Microsoft.NETCore.App.Runtime.win-arm64) | >= 10.0.0, <= 10.0.15 | 10.0.16 [Microsoft.NETCore.App.Runtime.win-x64](https://www.nuget.org/packages/Microsoft.NETCore.App.Runtime.win-x64) | >= 10.0.0, <= 10.0.15 | 10.0.16 [Microsoft.NETCore.App.Runtime.win-x86](https://www.nuget.org/packages/Microsoft.NETCore.App.Runtime.win-x86) | >= 10.0.0, <= 10.0.15 | 10.0.16 ### .NET 11.0 - affected runtime packages Package | Affected version | Patched version --- | --- | --- [Microsoft.NETCore.App.Runtime.win-arm64](https://www.nuget.org/packages/Microsoft.NETCore.App.Runtime.win-arm64) | = 11.0.0 | 11.0.1 [Microsoft.NETCore.App.Runtime.win-x64](https://www.nuget.org/packages/Microsoft.NETCore.App.Runtime.win-x64) | = 11.0.0 | 11.0.1 [Microsoft.NETCore.App.Runtime.win-x86](https://www.nuget.org/packages/Microsoft.NETCore.App.Runtime.win-x86) | = 11.0.0 | 11.0.1 ### Bundled MsQuic package Package | Affected version | Patched version --- | --- | --- [Microsoft.Native.Quic.MsQuic.Schannel](https://www.nuget.org/packages/Microsoft.Native.Quic.MsQuic.Schannel) | >= 2.5.12-ci.161034681, <= 2.5.12-ci.161034681 | — ## Advisory FAQ ### <a name="how-affected"></a>How do I know if I am affected? Check the deployed runtime and application package versions against the affected ranges above. Self-contained applications include their own runtime; updating a machine-wide runtime does not replace it. ### <a name="how-fix"></a>How do I fix the issue? Install the applicable .NET runtime version listed above. Restart applications. Rebuild and redeploy self-contained applications; updating a machine-wide runtime does not replace their embedded runtime. No patched version is listed for the bundled MsQuic package. ## Other Information ### Reporting Security Issues If you have found a potential security issue in a supported version of .NET, please report it to the Microsoft Security Response Center (MSRC) via the [MSRC Researcher Portal](https://msrc.microsoft.com/report/vulnerability/new). Further information can be found in the MSRC [Report an Issue FAQ](https://www.microsoft.com/msrc/faqs-report-an-issue). Security reports made through MSRC may qualify for the Microsoft .NET Bounty. Details of the Microsoft .NET Bounty Program including terms and conditions are at https://aka.ms/corebounty. ### Support You can ask questions about this issue on GitHub in the .NET GitHub organization. The main repos are located at https://github.com/dotnet/runtime. The Announcements repo (https://github.com/dotnet/Announcements) will contain this bulletin as an issue and will include a link to a discussion issue. You can ask questions in the linked discussion issue. ### Disclaimer The information provided in this advisory is provided "as is" without warranty of any kind. Microsoft disclaims all warranties, either express or implied, including the warranties of merchantability and fitness for a particular purpose. In no event shall Microsoft Corporation or its suppliers be liable for any damages whatsoever including direct, indirect, incidental, consequential, loss of business profits or special damages, even if Microsoft Corporation or its suppliers have been advised of the possibility of such damages. Some states do not allow the exclusion or limitation of liability for consequential or incidental damages so the foregoing limitation may not apply. ### External Links [CVE-2026-135352](https://www.cve.org/CVERecord?id=CVE-2026-135352) ### Acknowledgements - Jianliang Zhao & Zhiniang Peng with HUST, R4nger & mj with Kunlun Lab ### Revisions V1.0 (December 8, 2026): Advisory published.

## 影响版本

nuget:Microsoft.NETCore.App.Runtime.win-arm64 >= 10.0.0, <= 10.0.15(修复: 10.0.16); nuget:Microsoft.NETCore.App.Runtime.win-x64 >= 10.0.0, <= 10.0.15(修复: 10.0.16)

**包生态(GHSA)**:

- nuget:Microsoft.NETCore.App.Runtime.win-arm64 >= 10.0.0, <= 10.0.15(修复: 10.0.16)
- nuget:Microsoft.NETCore.App.Runtime.win-x64 >= 10.0.0, <= 10.0.15(修复: 10.0.16)
- nuget:Microsoft.NETCore.App.Runtime.win-x86 >= 10.0.0, <= 10.0.15(修复: 10.0.16)

> 已有官方修复版本,尽快升级。

## PoC 与武器化状态

暂无公开 PoC。

## 源码与资料

- 源码/包: [nuget:Microsoft.NETCore.App.Runtime.win-arm64](https://www.nuget.org/packages/Microsoft.NETCore.App.Runtime.win-arm64)
- [GitHub 代码中搜索此 CVE](https://github.com/search?q=GHSA-xgmw-vgg5-rr4v&type=code)(找 PoC/利用片段)
- [GitHub 安全通告检索](https://github.com/advisories?query=GHSA-xgmw-vgg5-rr4v)
- [分析文章检索](https://www.google.com/search?q=GHSA-xgmw-vgg5-rr4v+exploit+analysis)

## 复现建议

**要点**: 需服务端启用QUIC，发送构造的路径更新帧触发引用计数UAF
**影响面**: 通用运行时库，Windows全线受影响
**利用门槛**: 低(远程·免认证)

## 处置建议

升级.NET 10.0.16运行时；无法升级时禁用QUIC/HTTP3

## 参考

- [GHSA](https://github.com/advisories/GHSA-xgmw-vgg5-rr4v)
