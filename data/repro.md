# 高价值可复现漏洞库

> 自动维护,严格准入(每日新增限量,总量不限,永久保留)。
> 机器可读版: [`data/repro.json`](https://raw.githubusercontent.com/evenomn/actions-test/main/data/repro.json)
> 内网拉取: `git pull` 后读 `data/repro.md`,或 `curl https://raw.githubusercontent.com/evenomn/actions-test/main/data/repro.json`

**更新**: 2027-01-02 03:41 UTC · 共 **450** 条(强烈推荐 74 / 值得 376)

---

## 强烈推荐复现

### GitLab CI/CD正则缺陷未授权RCE
[CVE-2026-97229](https://nvd.nist.gov/vuln/detail/CVE-2026-97229) | P0 立即处置 | 开发运维/CI | CVSS 10.0 | EPSS 18.4% | 披露 2026-10-13 | 入库 2026-10-13
🔥 KEV 在野利用,限期 2026-11-01 | PoC 源码可用 | 开源,可源码审计复现
未认证攻击者可借CI/CD配置中的恶意正则触发服务端任意代码执行，CVSS 10.0且已在野利用
复现: 强烈推荐 — 未授权入口在CI/CD配置正则解析，提交含恶意正则的流水线配置触发 · 影响面: 自建代码托管平台，常暴露公网
处置: 升级至19.2.8/19.3.5/19.4.2；无法升级先禁用不可信项目的CI/CD运行
影响: gitlab gitlab >=19.2.0 <19.2.8; gitlab gitlab >=19.2.0 <19.2.8
PoC: [jburgess-r7/CVE-2026-97229-PoC 63★(有源码)](https://github.com/jburgess-r7/CVE-2026-97229-PoC) · [gandli/cve-2026-97229-lab 1★(仅README)](https://github.com/gandli/cve-2026-97229-lab)
参考: [厂商通告](https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-4-2-released/) · [参考](https://gitlab.com/gitlab-org/gitlab/-/work_items/630686) · [参考](https://hackerone.com/reports/4055749)

### ProFTPD mod_copy任意文件读写
[CVE-2015-3306](https://nvd.nist.gov/vuln/detail/CVE-2015-3306) | P0 立即处置 | CVSS 10.0 | EPSS 96.8% | 披露 2015-05-18 | 入库 2026-10-08
🔥 KEV 在野利用,限期 2026-10-11 | PoC 源码可用
远程攻击者可经SITE CPFR/CPTO命令读写任意文件，常导致服务器被控。
复现: 强烈推荐 — 未授权FTP连接，执行SITE CPFR/CPTO读写文件 · 影响面: FTP服务，常暴露公网或内网
处置: 升级到1.3.5a或更高；禁用mod_copy并限制FTP访问。
影响: proftpd proftpd
PoC: [t0kx/exploit-CVE-2015-3306 152★(有源码)](https://github.com/t0kx/exploit-CVE-2015-3306) · [nootropics/propane 2★(有源码)](https://github.com/nootropics/propane) · [NVD exploit 引用](https://www.exploit-db.com/exploits/36803/)
参考: [参考](http://lists.fedoraproject.org/pipermail/package-announce/2015-May/157053.html) · [参考](http://lists.fedoraproject.org/pipermail/package-announce/2015-May/157054.html) · [参考](http://lists.fedoraproject.org/pipermail/package-announce/2015-May/157581.html)

### HaloPSA 票单接口匿名认证绕过
[CVE-2026-160777](https://nvd.nist.gov/vuln/detail/CVE-2026-160777) | P0 立即处置 | CMS | CVSS 9.8 | EPSS 1.4% | 披露 2026-12-28 | 入库 2027-01-01
🔥 KEV 在野利用,限期 2027-01-03 | 有PoC
未授权请求 /api/Tickets 并置 _isimport=slack，即被当作可信 Slack 导入，越权读写票单数据。
复现: 强烈推荐 — 未授权 POST /api/Tickets，设 _isimport=slack 与 _importtype · 影响面: ITSM/PSA 平台，多暴露内网及公网
处置: 升级 2.250.115/2.264.9;限制外网访问/api/Tickets
影响: usehalo halopsa <2.250.115; usehalo halopsa >=2.251.0 <2.264.9
PoC: [Exploit-Index MSPNightmare/CVEs(未验证)(仅README)](https://github.com/MSPNightmare/CVEs) · [NVD exploit 引用](https://www.vulncheck.com/advisories/halopsa-2.250.115-and-beta-2.264.9-unauthenticated-authentication-bypass-via-slack-import-in-api-tickets)
参考: [参考](https://blog.previdian.com/halo2shell-halopsa/) · [厂商通告](https://status.haloservicesolutions.com/pages/incident/63ef45da7ee94905308a1a4a/6b318584f2a4d403d2308306) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-160777)

### SMA1000管理API认证绕过
[CVE-2026-152654](https://nvd.nist.gov/vuln/detail/CVE-2026-152654) | P0 立即处置 | 边界设备/VPN | CVSS 9.8 | EPSS 2.7% | 披露 2026-12-17 | 入库 2026-12-31
🔥 KEV 在野利用,限期 2026-12-31 | PoC 源码可用
未认证远程攻击者访问管理控制台REST API，绕过认证读取配置并修改安全设置
复现: 强烈推荐 — 未授权访问管理控制台REST API，构造请求绕过认证读配置 · 影响面: 边界VPN设备，管理面常暴露公网
处置: 升级至12.4.3-03670，限制管理接口公网暴露
影响: sonicwall sma8200v >=12.4.0 <12.4.3-03670; sonicwall sma7210_firmware >=12.4.0 <12.4.3-03670
PoC: [0x45dd/CVE-2026-152654 0★(仅README)](https://github.com/0x45dd/CVE-2026-152654) · [Keller-EC/NullConsole 0★(有源码)](https://github.com/Keller-EC/NullConsole)
参考: [厂商通告](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0024) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-152654)

### Fortinet边界设备认证绕过RCE
[CVE-2026-147577](https://nvd.nist.gov/vuln/detail/CVE-2026-147577) | P0 立即处置 | 边界设备/VPN | CVSS 9.8 | EPSS 1.0% | 披露 2026-12-09 | 入库 2026-12-10
🔥 KEV 在野利用,限期 2026-12-13 | 有PoC
未认证者可构造HTTP请求绕过FortiAnalyzer/Manager认证并执行命令。
复现: 强烈推荐 — 未授权访问管理Web接口，构造HTTP/HTTPS请求绕过认证 · 影响面: 边界安全设备，常暴露管理口
处置: 升级到8.0.3/7.6.9或按厂商公告修复
影响: fortinet fortianalyzer >=8.0.1 <8.0.3; fortinet fortianalyzer_cloud >=8.0.1 <8.0.3
PoC: [Sable-Research/CVE-2026-147577-Private-Module 1★(仅README)](https://github.com/Sable-Research/CVE-2026-147577-Private-Module) · [ansonhsu-ai/fortimanager-fortianalyzer-cve-2026-147577-ste 0★(仅README)](https://github.com/ansonhsu-ai/fortimanager-fortianalyzer-cve-2026-147577-ste)
参考: [厂商通告](https://fortiguard.fortinet.com/psirt/#9222) · [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-290) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-147577)

### BIG-IP APM VDI未授权RCE
[CVE-2026-145717](https://nvd.nist.gov/vuln/detail/CVE-2026-145717) | P0 立即处置 | 开发库/依赖 | CVSS 9.8 | 披露 2026-12-09 | 入库 2026-12-09
🔥 KEV 在野利用,限期 2026-12-12
未授权远程攻击者可向已配置VDI profile的BIG-IP APM发送构造请求，令TMM执行攻击者代码并控制设备。
复现: 强烈推荐 — 入口为APM虚拟服务器未授权请求，前置需已配置VDI profile · 影响面: 边界VPN接入网关，常暴露公网
处置: 升级至F5公告修复版本；暂无法升级时移除APM VDI配置
影响: F5(产品与版本待 NVD/厂商补充)
参考: [参考](https://my.f5.com/manage/s/article/K000163963)

### MiCollab AWV未认证命令注入
[CVE-2026-133323](https://nvd.nist.gov/vuln/detail/CVE-2026-133323) | P0 立即处置 | CVSS 9.8 | EPSS 2.5% | 披露 2026-11-19 | 入库 2026-11-25
🔥 KEV 在野利用,限期 2026-11-28 | PoC 源码可用
未认证攻击者可经AWV组件注入系统命令，以服务进程权限执行任意命令。
复现: 强烈推荐 — AWV组件未认证入口，构造恶意参数触发命令注入 · 影响面: 统一通信/会议系统，常暴露公网
处置: 升级厂商修复版本，限制AWV接口公网暴露并审计异常命令
影响: mitel micollab <=10.3.0.18
PoC: [Exploit-Index cveForge/CVE-2026-133323(未验证)(有源码)](https://github.com/cveForge/CVE-2026-133323)
参考: [厂商通告](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0012) · [参考](https://accenture.github.io/cyber-intelligence/micollab-exploitation/) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-133323)

### MiCollab 未认证XML注入RCE
[CVE-2026-133303](https://nvd.nist.gov/vuln/detail/CVE-2026-133303) | P0 立即处置 | CVSS 9.8 | EPSS 0.5% | 披露 2026-11-19 | 入库 2026-11-25
🔥 KEV 在野利用,限期 2026-11-28
未认证攻击者通过预置恶意内容注入 XML 参数，未做充分校验，可在系统上执行任意命令
复现: 强烈推荐 — AWV 未授权 XML 注入点，需先预置恶意内容再触发命令执行 · 影响面: 统一通信会议服务器，常暴露公网
处置: 升级至厂商最新版本，限制 AWV 公网暴露并排查入侵痕迹
影响: mitel micollab <=10.3.0.18
参考: [厂商通告](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0012) · [参考](https://accenture.github.io/cyber-intelligence/micollab-exploitation/) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-133303)

### Xen Orchestra认证绕过可接管
[CVE-2026-133469](https://nvd.nist.gov/vuln/detail/CVE-2026-133469) | P0 立即处置 | 容器/虚拟化 | CVSS 9.8 | EPSS 1.1% | 披露 2026-11-23 | 入库 2026-11-23
🔥 KEV 在野利用,限期 2026-11-28 | PoC 源码可用
未认证攻击者可绕过Xen Orchestra登录校验，进而接管虚拟化管理平台与宿主机资源
复现: 强烈推荐 — 未授权访问Web管理接口构造绕过请求，已有PoC可用 · 影响面: 虚拟化管理平台，常暴露于内网运维区
处置: 升级至6.9.2或6.10.1，并回溯排查历史访问日志
影响: xen-orchestra xen_orchestra_server <5.211.2; xen-orchestra xen_orchestra_server >5.213.0 <5.213.1
PoC: [Exploit-Index vatesfr/xen-orchestra(未验证)(有源码)](https://github.com/vatesfr/xen-orchestra) · [NVD exploit 引用](https://github.com/vatesfr/xen-orchestra/security/advisories/GHSA-2r3w-c2vx-fv5g)
参考: [厂商通告](https://docs.vates.tech/security-advisories/advisories/2026/vates-sa-2026-062) · [官方补丁](https://github.com/vatesfr/xen-orchestra/commit/50166fe3a49c02069d35ba9046ca4a1f77f4e11d) · [官方补丁](https://github.com/vatesfr/xen-orchestra/pull/10748)

### vCenter 目录服务认证绕过可接管平台
[CVE-2026-123890](https://nvd.nist.gov/vuln/detail/CVE-2026-123890) | P0 立即处置 | 容器/虚拟化 | CVSS 9.8 | EPSS 0.8% | 披露 2026-11-19 | 入库 2026-11-20
🔥 KEV 在野利用,限期 2026-11-23 | PoC 源码可用
未认证远程攻击者可绕过 VMware Directory Service 认证，取得 vCenter 管理权限并控制虚拟化平台
复现: 强烈推荐 — 对 vCenter 目录服务认证接口构造未授权请求，无需任何凭据 · 影响面: 虚拟化管理平台，运维区核心资产
处置: 升级至 9.1.1.0200 / 9.0.2.0200 / 8.0 U3m 并排查入侵痕迹
影响: vmware cloud_foundation >=5.0 <5.2.5; vmware telco_cloud_platform >=3.0 <=5.2
PoC: [sanMuSec/vcenter-80u3m-patch-download 1★(仅README)](https://github.com/sanMuSec/vcenter-80u3m-patch-download) · [LLCForge/CVE-2026-123890 0★(有源码)](https://github.com/LLCForge/CVE-2026-123890) · [NVD exploit 引用](https://cloud.google.com/blog/topics/threat-intelligence/armory-castle-exploits-vsphere?e=48754805)
参考: [厂商通告](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39495) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-123890)

### Expressway 硬编码凭据致远程Root执行
[CVE-2026-76466](https://nvd.nist.gov/vuln/detail/CVE-2026-76466) | P0 立即处置 | 网络设备 | CVSS 9.8 | EPSS 0.4% | 披露 2026-10-21 | 入库 2026-10-21
🔥 KEV 在野利用,限期 2026-11-23 | 有PoC
未认证远程攻击者利用数据库服务硬编码凭据，以 root 权限执行任意系统命令
复现: 强烈推荐 — 使用数据库服务内置硬编码凭据登录，网络可达即可 root 执行命令 · 影响面: 边界协作/VPN设备，常暴露公网
处置: 升级至 X15.5.20 及以上，限制管理面端口暴露
影响: cisco expressway <x15.5.20
PoC: [Exploit-Index dinosn/cve-2026-76466(未验证)(仅README)](https://github.com/dinosn/cve-2026-76466) · [NVD exploit 引用](https://www.f6.ru/media-center/press-releases/cisco-cve-2026-76466/)
参考: [厂商通告](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-vcs-static-cred-hr7EWZ8t) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-76466)

### Cisco邮件网关路径遍历RCE
[CVE-2026-76519](https://nvd.nist.gov/vuln/detail/CVE-2026-76519) | P0 立即处置 | 网络设备 | CVSS 9.8 | 披露 2026-10-14 | 入库 2026-10-14
🔥 KEV 在野利用,限期 2026-10-17 | 有PoC
未认证远程攻击者可利用AMP路径遍历写入任意文件，以root执行命令。
复现: 强烈推荐 — 入口AMP功能，未授权远程构造路径遍历请求写文件；默认配置可打。 · 影响面: 邮件安全网关，常暴露公网/邮件边界
处置: 升级至Cisco修复版本；无法升级则禁用AMP或限制邮件/管理接口访问。
影响: Cisco(产品与版本待 NVD/厂商补充)
PoC: [Mickysalivan/CVE-2026-76519-POC 0★(仅README)](https://github.com/Mickysalivan/CVE-2026-76519-POC)
参考: [参考](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-esa-afw-zqYJkjxp) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-76519)

### ONLYOFFICE文档服务器路径遍历RCE
[CVE-2021-3199](https://nvd.nist.gov/vuln/detail/CVE-2021-3199) | P0 立即处置 | OA/协同办公 | CVSS 9.8 | EPSS 8.2% | 披露 2021-01-26 | 入库 2026-10-08
🔥 KEV 在野利用,限期 2026-10-11 | 有PoC
远程攻击者经/upload图片参数/..遍历写入文件，在JWT场景可RCE。
复现: 强烈推荐 — 未授权或JWT场景访问/upload，图片参数含/..序列 · 影响面: OA协同办公，常暴露内网或公网
处置: 升级Document Server到5.6.3以上。
影响: onlyoffice document_server <5.6.3
PoC: [NVD exploit 引用](https://github.com/nola-milkin/poc_exploits/blob/master/CVE-2021-3199/poc_uploadImageFile.py)
参考: [参考](https://github.com/ONLYOFFICE/DocumentServer/blob/903fe5ab7a275bd69c3c3346af2d21cf87ebeabf/CHANGELOG.md#563) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2021-3199)

### BIG-IP APM 堆溢出未认证RCE
[CVE-2026-94127](https://nvd.nist.gov/vuln/detail/CVE-2026-94127) | P0 立即处置 | 边界设备/VPN | CVSS 9.8 | 披露 2026-09-22 | 入库 2026-09-29
🔥 KEV 在野利用,限期 2026-09-25 | PoC 源码可用
未认证攻击者向同时启用APM访问策略与OAuth配置的虚拟服务器发送恶意流量即可远程执行代码。
复现: 强烈推荐 — 前置需虚拟服务器配置 APM 访问策略与 OAuth 配置文件 · 影响面: 边界负载均衡/VPN，承载对外业务
处置: 升级到 17.1.4 或 17.5.2 及以上版本
影响: f5 big-ip_access_policy_manager >=17.0.0 <=17.1.3; f5 big-ip_access_policy_manager >=17.5.0 <=17.5.1
PoC: [watchtowrlabs/watchTowr-vs-f5-bigip-PreAuth-RCE-CVE-2026-94127 13★(有源码)](https://github.com/watchtowrlabs/watchTowr-vs-f5-bigip-PreAuth-RCE-CVE-2026-94127) · [FurkanKAYAPINAR/CVE-2026-94127 0★(有源码)](https://github.com/FurkanKAYAPINAR/CVE-2026-94127)
参考: [厂商通告](https://my.f5.com/manage/s/article/K000162605)

### Google Chromium Out-of-Bounds Write Vulnerability
[CVE-2024-3157](https://nvd.nist.gov/vuln/detail/CVE-2024-3157) | P0 立即处置 | 操作系统 | CVSS 9.6 | EPSS 0.9% | 披露 2024-04-10 | 入库 2026-12-16
🔥 KEV 在野利用,限期 2026-12-30 | PoC 源码可用 | 开源,可源码审计复现
复现: 强烈推荐
影响: google chrome <123.0.6312.122
PoC: [Exploit-Index fkie-cad/nvd-json-data-feeds(可信✓)(仅README)](https://github.com/fkie-cad/nvd-json-data-feeds) · [Exploit-Index gmh5225/vulnjs(未验证)(有源码)](https://github.com/gmh5225/vulnjs) · [Exploit-Index wh1ant/vulnjs(未验证)](https://github.com/wh1ant/vulnjs) · [NVD exploit 引用](https://issues.chromium.org/issues/331237485)
参考: [参考](https://chromereleases.googleblog.com/2024/04/stable-channel-update-for-desktop_10.html) · [参考](https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/5EW66LXDACTB5FCHLUPZOGD2KA2J62Q2/) · [参考](https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/EVEJEW7UCSUSK2J2FYQRZZPI74P2D3JP/)

### Barracuda ESG 认证绕过改配置
[CVE-2026-116606](https://nvd.nist.gov/vuln/detail/CVE-2026-116606) | P0 立即处置 | CVSS 9.3 | EPSS 1.6% | 披露 2026-11-02 | 入库 2026-11-03
🔥 KEV 在野利用,限期 2026-11-13 | 有PoC
未授权远程攻击者可调用配置导入恢复恶意备份，篡改设备全局配置
复现: 强烈推荐 — 未授权访问配置导入接口，提交构造备份包恢复 · 影响面: 邮件安全网关，常暴露公网
处置: 升级至9.4.0.030或更高版本
PoC: [Exploit-Index mandiant/Vulnerability-Disclosures(未验证)(仅README)](https://github.com/mandiant/Vulnerability-Disclosures)
参考: [参考](https://github.com/mandiant/Vulnerability-Disclosures/blob/master/2026/MNDT-2026-0042.md) · [参考](https://trust.barracuda.com/security/pre-authentication-authorization-bypass-command-injection) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-116606)

### LiteLLM自定义代码接口RCE
[CVE-2026-40217](https://nvd.nist.gov/vuln/detail/CVE-2026-40217) | P0 立即处置 | Web框架 | CVSS 8.8 | EPSS 17.0% | 披露 2026-04-10 | 入库 2026-11-19
🔥 KEV 在野利用,限期 2026-12-02 | PoC 源码可用
远程攻击者可经/guardrails/test_custom_code注入字节码执行任意代码
复现: 强烈推荐 — 访问/guardrails/test_custom_code提交恶意字节码 · 影响面: LLM网关，常暴露内网或公网
处置: 升级至最新版，限制/guardrails/test_custom_code访问
影响: litellm litellm <=2026-04-08
PoC: [Exploit-Index learner202649/CVE-2026-40217-PoC(未验证)(有源码)](https://github.com/learner202649/CVE-2026-40217-PoC) · [NVD exploit 引用](https://www.x41-dsec.de/lab/advisories/x41-2026-001-litellm/)
参考: [参考](https://access.redhat.com/errata/RHSA-2026:24866) · [参考](https://access.redhat.com/errata/RHSA-2026:30056) · [参考](https://access.redhat.com/security/cve/CVE-2026-40217)

### Ivanti ICS 认证欺骗致远程RCE
[CVE-2026-104935](https://nvd.nist.gov/vuln/detail/CVE-2026-104935) | P0 立即处置 | 边界设备/VPN | CVSS 8.6 | 披露 2026-10-13 | 入库 2026-10-13
🔥 KEV 在野利用,限期 2026-10-16 | 有PoC
远程未认证攻击者可伪造身份绕过ICS认证,执行任意命令,完全接管VPN设备。
复现: 强烈推荐 — 未授权访问ICS认证入口,构造伪造身份请求绕过认证并执行命令 · 影响面: 边界VPN设备,常暴露公网,可作跳板
处置: 升级至25.1.3.0;22.7R2.14及更早版本不受影响
影响: ivanti connect_secure >=25.1.0.0 <25.1.1.2; ivanti connect_secure >=25.1.2.0 <25.1.3.0
PoC: [ApexBreach/CVE-2026-104935-Proof-of-concept 0★(仅README)](https://github.com/ApexBreach/CVE-2026-104935-Proof-of-concept)
参考: [厂商通告](https://hub.ivanti.com/s/article/Security-Advisory-Ivanti-Connect-Secure-CVE-2026-104935) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-104935)

### OpenSSH musl环境密码认证绕过
[CVE-2026-123158](https://nvd.nist.gov/vuln/detail/CVE-2026-123158) | P0 立即处置 | 操作系统 | CVSS 8.1 | EPSS 1.0% | 披露 2026-11-05 | 入库 2026-11-09
🔥 KEV 在野利用,限期 2026-11-12 | PoC 源码可用 | 开源,可源码审计复现
未认证攻击者可对musl无PAM的sshd用超长密码登录特定账户，获取访问权限。
复现: 强烈推荐 — 针对musl无PAM的sshd，用256-1024字符密码尝试登录 · 影响面: 远程登录服务，公网暴露面广
处置: 升级OpenSSH至10.6p2或Alpine 3.21.10
影响: openbsd openssh <10.6; alpinelinux alpine_linux <3.21.10
PoC: [Exploit-Index 0xBlackash/CVE-2026-123158(未验证)(有源码)](https://github.com/0xBlackash/CVE-2026-123158) · [Exploit-Index Funcan/sshole(未验证)(有源码)](https://github.com/Funcan/sshole) · [Exploit-Index Galaxy-sc/CVE-2026-123158(未验证)](https://github.com/Galaxy-sc/CVE-2026-123158) · [NVD exploit 引用](https://github.com/predkambrij/sshhole-repro)
参考: [官方补丁](https://github.com/openssh/openssh-portable/commit/4353fdc43ef646c43a8dda7025cc1a898caf1482) · [参考](https://hachyderm.io/@damienmiller/117563026759098135) · [厂商通告](https://marc.info/?l=openssh-unix-dev&m=179388064263131&w=2)

### Struts2 DMI命令注入RCE
[CVE-2016-3081](https://nvd.nist.gov/vuln/detail/CVE-2016-3081) | P0 立即处置 | Web框架 | CVSS 8.1 | EPSS 93.4% | 披露 2016-04-26 | 入库 2026-10-08
🔥 KEV 在野利用,限期 2026-10-11 | 有PoC | 开源,可源码审计复现
远程攻击者在开启DMI时经method:前缀注入OGNL，导致任意代码执行。
复现: 强烈推荐 — 访问带method:前缀的Action注入OGNL；需开DMI · 影响面: Java Web框架，广泛部署于内网
处置: 升级至2.3.28.1以上并关闭DMI。
影响: apache struts、oracle siebel_e-billing
PoC: [NVD exploit 引用](http://packetstormsecurity.com/files/136856/Apache-Struts-2.3.28-Dynamic-Method-Invocation-Remote-Code-Execution.html)
参考: [参考](http://www.huawei.com/en/psirt/security-advisories/huawei-sa-20160527-01-struts2-en) · [官方补丁](http://www.oracle.com/technetwork/security-advisory/cpujul2016-2881720.html) · [厂商通告](http://www.oracle.com/technetwork/security-advisory/cpuoct2016-2881722.html)

### Danfoss控制器认证绕过可越权
[CVE-2025-41450](https://nvd.nist.gov/vuln/detail/CVE-2025-41450) | P0 立即处置 | CVSS 7.5 | EPSS 0.5% | 披露 2025-05-08 | 入库 2026-11-25
🔥 KEV 在野利用,限期 2026-12-09 | PoC 源码可用
未认证攻击者可绕过AK-SM 800A机组认证，读取或篡改制冷设备配置
复现: 强烈推荐 — 直接访问机组管理接口发起认证绕过，已有PoC可用 · 影响面: 制冷/楼宇控制设备，OT侧暴露风险
处置: 升级至4.2及以上，隔离机组管理网段
影响: danfoss ak-sm_800a_firmware <4.2
PoC: [Exploit-Index Nero22k/CVE-2025-41450_poc(未验证)(有源码)](https://github.com/Nero22k/CVE-2025-41450_poc) · [Exploit-Index fkie-cad/nvd-json-data-feeds(可信✓)(仅README)](https://github.com/fkie-cad/nvd-json-data-feeds) · [Exploit-Index msuiche/fromagegate(未验证)](https://github.com/msuiche/fromagegate)
参考: [厂商通告](https://www.danfoss.com/en/service-and-support/coordinated-vulnerability-disclosure/danfoss-security-advisories/dsa-2025-03-01/) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2025-41450)

### BroadWorks XXE 未授权读文件
[CVE-2026-20320](https://nvd.nist.gov/vuln/detail/CVE-2026-20320) | P0 立即处置 | ERP/业务系统 | CVSS 7.5 | EPSS 0.4% | 披露 2026-08-19 | 入库 2026-11-10
🔥 KEV 在野利用,限期 2026-11-24 | 有PoC
未授权远程攻击者可利用OCI XML解析器读取系统敏感配置文件
复现: 强烈推荐 — 向OCI XML解析端点提交外部实体载荷读取文件 · 影响面: 统一通信平台，常暴露企业网络
处置: 升级至Cisco BroadWorks修复版本
影响: cisco broadworks_application_delivery_platform <ri.2026.07; cisco broadworks_application_server <2026.0
PoC: [NVD exploit 引用](https://malbearlabs.com/posts/operation-snowball-inside-an-autonomous-ai-intrusion-campaign)
参考: [厂商通告](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-bworks-xxe-uwUd7CEt) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-20320)

### SonicOS SSLVPN认证绕过致MFA失效
[CVE-2026-19868](https://nvd.nist.gov/vuln/detail/CVE-2026-19868) | P0 立即处置 | 边界设备/VPN | CVSS 7.5 | 披露 2026-11-06 | 入库 2026-11-07
🔥 KEV 在野利用,限期 2026-11-20
持有备用认证方式有效凭据者可绕过SAML认证与MFA，远程登录SSLVPN获取内网访问权限
复现: 强烈推荐 — 需具备备用认证方式的有效凭据，向SSLVPN登录接口提交以绕过SAML · 影响面: 边界SSL VPN设备，常暴露公网
处置: 升级至SonicWall修复版本；临时禁用SSLVPN或强制SAML+MFA校验
参考: [参考](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0014) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-19868)

### Junos BIND TKEY查询拒绝服务
[CVE-2015-5477](https://nvd.nist.gov/vuln/detail/CVE-2015-5477) | P0 立即处置 | 网络设备 | CVSS 7.5 | EPSS 91.8% | 披露 2015-07-29 | 入库 2026-10-10
🔥 KEV 在野利用,限期 2026-10-11 | PoC 源码可用
远程攻击者发送TKEY查询触发断言失败，导致named退出，DNS服务中断
复现: 强烈推荐 — 向DNS服务端口发送构造TKEY查询，无需认证，观察named退出 · 影响面: 边界/内网DNS设备，常暴露
处置: 升级到含BIND修复的Junos版本，临时限制TKEY查询
影响: juniper junos <12.1; juniper junos >=13.1 <13.2
PoC: [tintinweb/pub 265★(仅README)](https://github.com/tintinweb/pub) · [robertdavidgraham/cve-2015-5477 64★(有源码)](https://github.com/robertdavidgraham/cve-2015-5477) · [NVD exploit 引用](https://www.exploit-db.com/exploits/37721/)
参考: [参考](http://kb.juniper.net/InfoCenter/index?page=content&id=JSA10718) · [参考](http://lists.fedoraproject.org/pipermail/package-announce/2015-August/163006.html) · [参考](http://lists.fedoraproject.org/pipermail/package-announce/2015-August/163007.html)

### Mikrotik RouterOS Improper Enforcement of Behavioral Workflow Vulnerability
[CVE-2026-67279](https://nvd.nist.gov/vuln/detail/CVE-2026-67279) | P0 立即处置 | 网络设备 | CVSS 6.5 | EPSS 1.0% | 披露 2026-09-05 | 入库 2026-09-29
🔥 KEV 在野利用,限期 2026-09-28 | PoC 源码可用
复现: 强烈推荐
影响: mikrotik routeros >=6.0 <6.49.21; mikrotik routeros >=7.0 <7.23.4
PoC: [HackSpeak/CVE-2026-67279 5★(有源码)](https://github.com/HackSpeak/CVE-2026-67279) · [gagaltotal/CVE-2026-mikrotik-poc 3★(有源码)](https://github.com/gagaltotal/CVE-2026-mikrotik-poc) · [NVD exploit 引用](https://npratley.net/reversing-mikrotiks-silent-patch-the-routeros-7-23-4-fix-they-wouldnt-explain/)
参考: [厂商通告](https://mikrotik.com/supportsec/september-2026-vulnerability/)

### Grafana Cross-Site Scripting and Open Redirect Vulnerability
[CVE-2025-4123](https://nvd.nist.gov/vuln/detail/CVE-2025-4123) | P0 立即处置 | 监控运维 | CVSS 6.1 | EPSS 97.4% | 披露 2025-05-22 | 入库 2026-12-17
🔥 KEV 在野利用,限期 2026-12-30 | 有PoC | 开源,可源码审计复现
复现: 强烈推荐
影响: grafana grafana <10.4.18; grafana grafana >=11.2.0 <11.2.9
PoC: [Exploit-Index ARPSyndicate/cve-scores(可信✓)(仅README)](https://github.com/ARPSyndicate/cve-scores) · [Exploit-Index B1ack4sh/Blackash-CVE-2025-4123(未验证)](https://github.com/B1ack4sh/Blackash-CVE-2025-4123) · [Exploit-Index DesDoTvl/CVE-2025-4123grafana(未验证)](https://github.com/DesDoTvl/CVE-2025-4123grafana) · [NVD exploit 引用](https://www.exploit-db.com/exploits/52491)
参考: [厂商通告](https://grafana.com/blog/2025/05/23/grafana-security-release-medium-and-high-severity-security-fixes-for-cve-2025-4123-and-cve-2025-3580/) · [厂商通告](https://grafana.com/security/security-advisories/cve-2025-4123/) · [参考](https://csirt.regione.toscana.it/impiego-di-agenti-di-ia-in-campagne-di-compromissione-automatizzate-bl01-261123-csirt-ita/)

### Strapi 管理员面板信息泄露
[CVE-2023-22894](https://nvd.nist.gov/vuln/detail/CVE-2023-22894) | P0 立即处置 | CMS | CVSS 4.9 | EPSS 1.7% | 披露 2023-04-19 | 入库 2026-10-08
🔥 KEV 在野利用,限期 2026-10-11 | PoC 源码可用
拥有管理面板权限的攻击者可滥用查询过滤器，获取敏感用户信息。
复现: 强烈推荐 — 入口：管理面板用户查询；需管理员权限；滥用 filters 过滤参数 · 影响面: CMS 后台，管理员权限利用
处置: 升级到 4.8.0 或更高版本
影响: strapi strapi >=3.2.1 <4.8.0
PoC: [Saboor-Hakimi/CVE-2023-22894 13★(有源码)](https://github.com/Saboor-Hakimi/CVE-2023-22894) · [maxntv/CVE-2023-22894-PoC 0★(有源码)](https://github.com/maxntv/CVE-2023-22894-PoC) · [NVD exploit 引用](https://www.ghostccamm.com/blog/multi_strapi_vulns/)
参考: [参考](https://github.com/strapi/strapi/releases) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2023-22894)

### Cisco 邮件网关SMTP头注入RCE
[CVE-2026-131530](https://nvd.nist.gov/vuln/detail/CVE-2026-131530) | P0 立即处置 | 网络设备 | 入库 2026-12-09
🔥 KEV 在野利用,限期 2026-12-12
未授权攻击者向邮件网关投递构造邮件，在SMTP头注入代码触发反垃圾引擎求值，以root执行系统命令。
复现: 强烈推荐 — 直接投递含恶意SMTP头的邮件即可，无需认证 · 影响面: 边界邮件安全网关，公网可达
处置: 升级AsyncOS至厂商修复版本；临时关闭反垃圾引擎头解析缓解

### ColdFusion XXE可致远程代码执行
[CVE-2026-130526](https://nvd.nist.gov/vuln/detail/CVE-2026-130526) | P1 重点关注 | Web中间件 | CVSS 10.0 | 披露 2026-12-08 | 入库 2026-12-09
未授权攻击者向ColdFusion XML解析入口提交恶意外部实体，可致任意代码执行。
复现: 强烈推荐 — 入口XML解析接口，提交带外部实体的XXE载荷；无需认证。 · 影响面: 公网Web中间件，易成RCE入口
处置: 升级ColdFusion至厂商修复版本；禁用外部实体解析并限制公网访问。
影响: Adobe(产品与版本待 NVD/厂商补充)
参考: [参考](https://www.adobe.com/trust/security/products/coldfusion/apsb26-192.html)

### TeamViewer客户端未授权RCE
[CVE-2026-125690](https://nvd.nist.gov/vuln/detail/CVE-2026-125690) | P0 立即处置 | CVSS 10.0 | 披露 2026-12-07 | 入库 2026-12-08
PoC 源码可用
未授权攻击者可链式利用Remote、Tensor和ONE客户端缺陷，远程执行代码并完全控制主机
复现: 强烈推荐 — 按厂商公告定位受影响客户端版本与攻击链入口，细节未公开 · 影响面: TeamViewer客户端，广泛部署
处置: 立即升级至厂商公告修复版本；排查受影响客户端
PoC: [CoreUpdate-com/CVE-2026-125690-selfassessment 0★(有源码)](https://github.com/CoreUpdate-com/CVE-2026-125690-selfassessment) · [foxcornlab/teamviewer-scanner 0★(有源码)](https://github.com/foxcornlab/teamviewer-scanner)
参考: [参考](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/tv-2026-1017/)

### Ivanti ITSM 反序列化未授权RCE
[CVE-2026-126124](https://nvd.nist.gov/vuln/detail/CVE-2026-126124) | P1 重点关注 | 边界设备/VPN | CVSS 10.0 | 披露 2026-12-08 | 入库 2026-12-08
远程未授权攻击者可向ITSM服务提交恶意序列化数据，在服务器端执行任意代码并完全接管系统
复现: 强烈推荐 — 未授权入口：向ITSM服务提交恶意序列化载荷，无需任何凭据 · 影响面: IT服务管理平台，常暴露于内网或公网
处置: 升级至 2026.3.1.3 或安装2026年11月安全补丁
影响: Ivanti(产品与版本待 NVD/厂商补充)
参考: [参考](https://hub.ivanti.com/s/article/Security-Advisory-Ivanti-ITSM-Multiple-CVEs)

### D-Link DIR-600L栈溢出远程利用
[CVE-2026-133993](https://nvd.nist.gov/vuln/detail/CVE-2026-133993) | P1 重点关注 | 网络设备 | CVSS 10.0 | 披露 2026-11-21 | 入库 2026-11-21
远程攻击者可向gena.cgi的service参数传入超长数据，触发栈溢出，可能导致代码执行。
复现: 强烈推荐 — 访问gena.cgi的GENA订阅处理，向service参数传超长数据触发溢出 · 影响面: 边界路由器，公网管理面暴露
处置: 联系厂商升级固件；临时限制gena.cgi访问
参考: [参考](https://github.com/ruanyi101/router-firmware-security-advisories/blob/main/router-firmware-GitHub-advisories/related-findings/D-Link-DIR-600L-gena-cgi-stack-overflow-review.md) · [参考](https://vuldb.com/cve/CVE-2026-133993) · [参考](https://vuldb.com/submit/1052046)

### OA协同办公未认证内存破坏RCE
[CVE-2026-76964](https://nvd.nist.gov/vuln/detail/CVE-2026-76964) | P1 重点关注 | OA/协同办公 | CVSS 10.0 | 披露 2026-11-10 | 入库 2026-11-10
未认证攻击者发送构造网络流量触发内存破坏，可能执行任意代码并完全控制系统。
复现: 强烈推荐 — 向未认证网络入口发送构造流量，观察内存破坏与代码执行迹象 · 影响面: OA/协同办公,网络入口暴露
处置: 升级至修复版本；限制OA网络入口并监测异常内存破坏流量。
参考: [参考](https://me.sap.com/notes/3778530) · [参考](https://url.sap/sapsecuritypatchday)

### AAD App Proxy认证绕过提权
[CVE-2026-97785](https://nvd.nist.gov/vuln/detail/CVE-2026-97785) | P1 重点关注 | CVSS 10.0 | 披露 2026-10-22 | 入库 2026-10-23
未授权攻击者可经网络绕过认证，提升AAD App Proxy权限
复现: 强烈推荐 — 未授权访问AAD App Proxy认证端点，构造请求绕过 · 影响面: 身份代理边界，常暴露公网
处置: 应用微软修复，审计App Proxy认证日志与权限
影响: Microsoft(产品与版本待 NVD/厂商补充)
参考: [参考](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-97785)

### GitLab未认证RCE整数溢出
[CVE-2026-110264](https://nvd.nist.gov/vuln/detail/CVE-2026-110264) | P1 重点关注 | 开发运维/CI | CVSS 10.0 | 披露 2026-10-22 | 入库 2026-10-22
未认证用户可通过特制请求触发整数溢出，在GitLab服务器执行任意代码
复现: 强烈推荐 — 未授权入口，构造特制编译请求触发整数溢出 · 影响面: 内网GitLab，代码仓库与CI核心
处置: 升级至18.11.13/19.3.6/19.4.3/19.5.1等修复版
影响: GitLab(产品与版本待 NVD/厂商补充)
参考: [参考](https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-5-1-released/) · [参考](https://gitlab.com/gitlab-org/gitlab/-/work_items/633633) · [参考](https://hackerone.com/reports/4093475)

### Robustel M1200登录命令注入RCE
[CVE-2026-71999](https://nvd.nist.gov/vuln/detail/CVE-2026-71999) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-30 | 入库 2026-12-31
未认证远程攻击者在/weblogin用户名中注入$(...)命令，以root执行任意命令
复现: 强烈推荐 — 未授权POST /weblogin，用户名注入$(...)命令以root执行 · 影响面: 蜂窝路由器/边界设备，常暴露公网
处置: 升级至5.3.7，限制管理界面访问并过滤命令替换字符
参考: [参考](https://support.robustel.com/portal/en/kb/articles/m1200-firmware-download) · [参考](https://support.robustel.com/portal/en/kb/vulnerability-reports) · [参考](https://www.vulncheck.com/advisories/robustel-m1200-before-5.3.7-unauthenticated-os-command-injection-via-login-username)

### FusionPBX传真钩子未授权命令注入
[CVE-2026-151154](https://nvd.nist.gov/vuln/detail/CVE-2026-151154) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-14 | 入库 2026-12-14
PoC 源码可用
未授权攻击者呼叫入站传真号码并在Caller ID名注入shell载荷，以FreeSWITCH账户执行命令
复现: 强烈推荐 — 呼叫入站传真号码，Caller ID 名置无空格 shell 载荷 · 影响面: VoIP/传真服务器，常暴露公网
处置: 升级修复版本；无修复则禁用入站传真并过滤Caller ID特殊字符
PoC: [googlesky/CVE-2026-151154 0★(有源码)](https://github.com/googlesky/CVE-2026-151154) · [hashgraph-online/fusionpbx-151154-caller-id-injection 0★(仅README)](https://github.com/hashgraph-online/fusionpbx-151154-caller-id-injection)
参考: [参考](https://github.com/fusionpbx/fusionpbx/blob/5.6.5/app/fax/resources/classes/fax.php#L195) · [参考](https://github.com/fusionpbx/fusionpbx/blob/5.6.5/app/switch/resources/scripts/app/fax/resources/scripts/hangup_rx.lua#L405-L426) · [参考](https://github.com/fusionpbx/fusionpbx/blob/5.6.5/app/switch/resources/scripts/app/fax/resources/scripts/hangup_rx.lua#L56-L71)

### D-Link DIR-820LW未授权RCE
[CVE-2026-151073](https://nvd.nist.gov/vuln/detail/CVE-2026-151073) | P1 重点关注 | 网络设备 | CVSS 9.8 | 披露 2026-12-13 | 入库 2026-12-14
未授权攻击者向api_page参数注入shell元字符，可root身份执行任意命令控制路由器
复现: 强烈推荐 — 未授权请求 api_name=login，api_page 填入含分号的命令 · 影响面: 家用/小型办公路由器，常暴露公网
处置: 升级固件至厂商修复版本；无修复时关闭远程管理并限制公网访问
影响: D-Link(产品与版本待 NVD/厂商补充)
参考: [参考](https://github.com/V0idTr4ce/iot-security-advisories/blob/bcaa37f7e033a77b761d6f8e58eeb1e376473cf0/github_public_refs/d-link/dir-820lw/2026.12.13-d-link-dir-820lw-mydlink-dispatcher-api-page-command-injection.md) · [参考](https://supportannouncement.us.dlink.com/announcement/publication.aspx?name=SAP10264) · [参考](https://www.vulncheck.com/advisories/d-link-dir-820lw-through-1-01alb12-os-command-injection-via-api-page)

### Exchange未认证UAF可远程执行代码
[CVE-2026-118158](https://nvd.nist.gov/vuln/detail/CVE-2026-118158) | P0 立即处置 | 邮件系统 | CVSS 9.8 | 披露 2026-12-08 | 入库 2026-12-09
未授权攻击者经网络触发释放后重用,可在Exchange服务器上执行任意代码,无需凭据
复现: 强烈推荐 — 未授权访问Exchange网络服务,构造特制请求触发UAF · 影响面: 公网邮件服务器,含域内凭据
处置: 尽快安装微软Exchange最新累积安全更新,排查异常进程
影响: Microsoft(产品与版本待 NVD/厂商补充)
参考: [参考](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-118158)

### Exchange未认证UAF可执行代码
[CVE-2026-132575](https://nvd.nist.gov/vuln/detail/CVE-2026-132575) | P0 立即处置 | 邮件系统 | CVSS 9.8 | 披露 2026-12-08 | 入库 2026-12-09
未授权攻击者通过网络请求触发释放后重用,可在Exchange服务器上执行任意代码
复现: 强烈推荐 — 未授权访问Exchange网络接口,构造特制请求触发UAF · 影响面: 公网邮件服务器,横向渗透跳板
处置: 安装微软Exchange最新累积安全更新,加强邮件网关监测
影响: Microsoft(产品与版本待 NVD/厂商补充)
参考: [参考](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-132575)

### Ivanti vTM 缺失认证绕过管理员
[CVE-2026-141275](https://nvd.nist.gov/vuln/detail/CVE-2026-141275) | P1 重点关注 | 边界设备/VPN | CVSS 9.8 | 披露 2026-12-08 | 入库 2026-12-08
远程未授权攻击者可绕过管理员认证直接登入，获得流量管理设备的完全管理权限
复现: 强烈推荐 — 未授权访问管理接口，构造请求绕过认证获取管理员会话 · 影响面: 应用交付/负载均衡设备，常暴露公网
处置: 升级至 22.9R7，无法升级时限制管理面访问
影响: Ivanti(产品与版本待 NVD/厂商补充)
参考: [参考](https://hub.ivanti.com/s/article/Security-Advisory-Ivanti-Virtual-Traffic-Manager-CVE-2026-141275-CVE-2026-142393)

### ONLYOFFICE默认密钥伪造令牌
[CVE-2026-142118](https://nvd.nist.gov/vuln/detail/CVE-2026-142118) | P1 重点关注 | OA/协同办公 | CVSS 9.8 | 披露 2026-12-07 | 入库 2026-12-07
未认证攻击者利用共享默认密钥伪造管理员令牌，获取门户管理员权限。
复现: 强烈推荐 — 利用默认共享密钥签发管理员令牌，访问门户认证接口 · 影响面: OA门户，公网/内网均可能暴露
处置: 升级修复版本并更换令牌签名密钥
参考: [参考](https://www.onlyoffice.com/blog/2026/11/onlyoffice-workspace-12-9)

### 泛微E-cology未授权文件上传致RCE
[CVE-2021-48023](https://nvd.nist.gov/vuln/detail/CVE-2021-48023) | P1 重点关注 | OA/协同办公 | CVSS 9.8 | 披露 2026-11-18 | 入库 2026-11-18
未授权者向uploadOperation.jsp发送multipart请求上传JSP木马可获服务器权限
复现: 强烈推荐 — 未授权POST uploadOperation.jsp上传JSP · 影响面: 公网OA系统，常暴露，易被批量利用
处置: 升级至官方修复版本；无法升级时限制该接口访问并检查上传目录。
参考: [参考](https://github.com/Ershu1/2021_Hvv/blob/main/%E6%B3%9B%E5%BE%AEOAV9%20%E5%89%8D%E5%8F%B0%E6%96%87%E4%BB%B6%E4%B8%8A%E4%BC%A0.md) · [参考](https://github.com/PeiQi0/PeiQi-WIKI-Book/blob/main/docs/wiki/oa/%E6%B3%9B%E5%BE%AEOA/%E6%B3%9B%E5%BE%AEOA%20E-Cology%20uploadOperation.jsp%20%E4%BB%BB%E6%84%8F%E6%96%87%E4%BB%B6%E4%B8%8A%E4%BC%A0.md) · [参考](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/vulnerabilities/weaver/oa-v9-uploads-file.yaml)

### FortiMail HA命令注入未授权RCE
[CVE-2026-126148](https://nvd.nist.gov/vuln/detail/CVE-2026-126148) | P0 立即处置 | 边界设备/VPN | CVSS 9.8 | 披露 2026-11-11 | 入库 2026-11-12
PoC 源码可用
未授权攻击者向FortiMail发送特制HA加入请求包，可注入系统命令执行任意代码。
复现: 强烈推荐 — 入口为HA join-request报文；需HA相关功能可达 · 影响面: 邮件网关，常暴露公网
处置: 升级至Fortinet公告修复版本；限制HA加入接口暴露
影响: Fortinet(产品与版本待 NVD/厂商补充)
PoC: [googlesky/CVE-2026-126148 0★(有源码)](https://github.com/googlesky/CVE-2026-126148)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-200)

### FortiManager未授权RCE
[CVE-2026-126261](https://nvd.nist.gov/vuln/detail/CVE-2026-126261) | P1 重点关注 | 边界设备/VPN | CVSS 9.8 | 披露 2026-11-10 | 入库 2026-11-11
未授权攻击者只要可达FGFM端口，即可发送特制报文执行代码或命令，完全接管FortiManager。
复现: 强烈推荐 — 直连FGFM端口发送特制报文，无需认证即可触发命令执行 · 影响面: 边界管理设备，FGFM端口常暴露
处置: 按厂商公告升级修复版本，并限制FGFM端口仅对可信设备开放
影响: Fortinet(产品与版本待 NVD/厂商补充)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-275)

### FortiMail路径遍历未授权执行命令
[CVE-2026-126147](https://nvd.nist.gov/vuln/detail/CVE-2026-126147) | P0 立即处置 | 边界设备/VPN | CVSS 9.8 | 披露 2026-11-11 | 入库 2026-11-11
未授权攻击者通过构造请求利用FortiMail路径遍历，可能执行任意命令或代码。
复现: 强烈推荐 — 未授权请求触发路径遍历并注入命令；针对Web接口 · 影响面: 邮件安全网关，常暴露公网
处置: 按Fortinet公告升级FortiMail；限制管理接口暴露。
影响: Fortinet(产品与版本待 NVD/厂商补充)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-199)

### API Connect签名校验绕过
[CVE-2026-17301](https://nvd.nist.gov/vuln/detail/CVE-2026-17301) | P0 立即处置 | CVSS 9.8 | EPSS 0.4% | 披露 2026-11-07 | 入库 2026-11-07
未认证攻击者可构造签名校验缺陷的请求绕过认证，获得未授权访问。
复现: 强烈推荐 — 构造签名校验缺陷的认证请求绕过认证 · 影响面: API网关认证入口，暴露公网
处置: 立即升级至厂商修复版本；限制认证接口公网暴露
参考: [参考](https://www.ibm.com/support/pages/node/7295635) · [参考](https://www.ibm.com/support/pages/node/7295637)

### API Connect认证绕过控网关
[CVE-2026-17313](https://nvd.nist.gov/vuln/detail/CVE-2026-17313) | P0 立即处置 | ERP/业务系统 | CVSS 9.8 | EPSS 0.8% | 披露 2026-11-07 | 入库 2026-11-07
远程攻击者可走替代路径绕过认证，读取敏感信息并接管网关配置。
复现: 强烈推荐 — 访问可绕过认证的替代路径，需可达管理接口 · 影响面: API网关管理面，敏感配置中心
处置: 立即升级至厂商修复版本；限制管理面公网访问
参考: [参考](https://www.ibm.com/support/pages/node/7295635)

### FortiSandbox 认证绕过致远程命令执行
[CVE-2026-107656](https://nvd.nist.gov/vuln/detail/CVE-2026-107656) | P0 立即处置 | 边界设备/VPN | CVSS 9.8 | 披露 2026-10-26 | 入库 2026-10-26
有PoC
未认证远程攻击者构造恶意 HTTP 请求绕过认证路径，以设备权限执行任意代码或命令
复现: 强烈推荐 — 未授权构造 HTTP 请求走备用路径绕过认证，再注入命令执行 · 影响面: Fortinet 安全设备，常暴露公网与管理网
处置: 升级至厂商修复版本，限制管理接口公网暴露并排查异常 HTTP 请求
影响: Fortinet(产品与版本待 NVD/厂商补充)
PoC: [Ghost-Bx1/Fortinet-Exploits-CVE-2026-39808-106173-107656 0★(仅README)](https://github.com/Ghost-Bx1/Fortinet-Exploits-CVE-2026-39808-106173-107656)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-185)

### WebLogic 未认证 T3/IIOP
[CVE-2026-83399](https://nvd.nist.gov/vuln/detail/CVE-2026-83399) | P0 立即处置 | Web中间件 | CVSS 9.8 | 披露 2026-10-20 | 入库 2026-10-20
未认证攻击者可通过网络经 T3/IIOP 访问 WebLogic Core，轻松入侵并控制该服务器。
复现: 强烈推荐 — 未授权经 T3/IIOP 访问 WebLogic Core，需暴露该协议 · 影响面: Oracle WebLogic，公网/内网 Web 中间件
处置: 应用 Oracle 补丁，限制 T3/IIOP 访问并隔离管理网络
影响: Oracle(产品与版本待 NVD/厂商补充)
参考: [参考](https://www.oracle.com/security-alerts/cpuoct2026.html)

### FortiSIEM 路径遍历未认证RCE
[CVE-2026-106173](https://nvd.nist.gov/vuln/detail/CVE-2026-106173) | P1 重点关注 | 边界设备/VPN | CVSS 9.8 | 披露 2026-10-13 | 入库 2026-10-13
未认证攻击者向FortiSIEM发送特制数据包，经路径遍历执行未授权代码或命令。
复现: 强烈推荐 — 未认证向FortiSIEM服务端口发送含遍历路径的特制数据包 · 影响面: 安全运维平台，内网部署暴露
处置: 升级FortiSIEM至厂商修复版本（受影响7.5.0）
影响: Fortinet(产品与版本待 NVD/厂商补充)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-180)

### Juniper J-Web认证绕过致接管
[CVE-2026-101954](https://nvd.nist.gov/vuln/detail/CVE-2026-101954) | P0 立即处置 | 网络设备 | CVSS 9.8 | 披露 2026-10-14 | 入库 2026-10-14
未认证攻击者访问已启用的J-Web HTTP/HTTPS，绕过认证获root配置权限并接管设备。
复现: 强烈推荐 — 未授权访问J-Web HTTP/HTTPS或NETCONF，需Web管理已启用 · 影响面: Junos管理面，常暴露内网或公网
处置: 升级至厂商修复版本；禁用J-Web或限制管理面访问
影响: Juniper(产品与版本待 NVD/厂商补充)
参考: [参考](https://supportportal.juniper.net/JSA112187)

### HAProxy 管理端点缺失认证越权
[CVE-2026-109575](https://nvd.nist.gov/vuln/detail/CVE-2026-109575) | P1 重点关注 | Web中间件 | CVSS 9.8 | 披露 2026-10-12 | 入库 2026-10-13
未认证攻击者只要可达HTTP或UNIX管理端点即可绕过凭据获得完整API管理权限，读取或替换HAProxy配置。
复现: 强烈推荐 — 直接请求暴露的HTTP或UNIX管理端点，无需凭据调用管理API · 影响面: 边界负载均衡管理面，可致接管
处置: 限制管理端点暴露并加认证；关注厂商补丁
参考: [参考](https://github.com/haproxytech/dataplaneapi/commit/c3ae4e3ccff5490d44650565e445c4b15e8aff8c) · [参考](https://github.com/haproxytech/dataplaneapi/releases/tag/v3.4.4) · [参考](https://www.haproxy.com/documentation/haproxy-data-plane-api/)

### DataPower堆溢出未认证RCE
[CVE-2026-14269](https://nvd.nist.gov/vuln/detail/CVE-2026-14269) | P0 立即处置 | CVSS 9.8 | 披露 2026-10-08 | 入库 2026-10-08
未认证远程攻击者可利用边界检查不当触发堆溢出，在DataPower上执行任意代码。
复现: 强烈推荐 — 未认证向网关服务发送恶意请求触发堆溢出 · 影响面: 边界网关设备，常暴露公网
处置: 立即升级至修复版本；限制网关服务公网暴露
参考: [参考](https://www.ibm.com/support/pages/node/7289775)

### Versa OS用户名字段命令注入
[CVE-2026-107240](https://nvd.nist.gov/vuln/detail/CVE-2026-107240) | P1 重点关注 | CVSS 9.6 | EPSS 0.5% | 披露 2026-11-10 | 入库 2026-12-01
未认证攻击者从公开页面获取CSRF令牌，在用户名字段注入换行符，以服务用户执行任意命令。
复现: 强烈推荐 — 未授权GET获取CSRF令牌，向用户名字段注入换行符执行命令 · 影响面: Versa SD-WAN/安全网关，边界暴露
处置: 升级至21.2.3以上/23.1.2以上，或限制管理面访问
影响: versa-networks versa_operating_system >=21.1.1 <=21.2.3; versa-networks versa_operating_system >=23.1.0 <23.1.2
参考: [厂商通告](https://security-portal.versa-networks.com/emailbulletins/6af2299bdd1c93ddc0a3e832)

### NetScaler ADC 内存溢出 RCE
[CVE-2026-107406](https://nvd.nist.gov/vuln/detail/CVE-2026-107406) | P1 重点关注 | 边界设备/VPN | CVSS 9.5 | 披露 2026-10-08 | 入库 2026-10-09
PoC 源码可用
远程攻击者可利用 NetScaler ADC 内存溢出，执行任意代码或造成拒绝服务。
复现: 强烈推荐 — 入口：NetScaler ADC 网络服务；触发内存溢出；需确认暴露端口 · 影响面: 边界设备，公网高暴露
处置: 关注 Citrix 补丁，升级至厂商修复版本
影响: Citrix(产品与版本待 NVD/厂商补充)
PoC: [ThomasPoppelgaard/netscaler-ctx697096-checker 18★(有源码)](https://github.com/ThomasPoppelgaard/netscaler-ctx697096-checker)
参考: [参考](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697191)

### NetScaler SVM认证绕过
[CVE-2026-141110](https://nvd.nist.gov/vuln/detail/CVE-2026-141110) | P0 立即处置 | 边界设备/VPN | CVSS 9.4 | 披露 2026-12-10 | 入库 2026-12-11
未授权攻击者可绕过NetScaler SVM认证，访问管理功能并控制设备
复现: 强烈推荐 — 未授权访问SVM管理接口即可触发认证绕过，无需凭据 · 影响面: 边界NetScaler管理面，常暴露
处置: 升级NetScaler SVM至14.1-73.64/13.1-64.43+
影响: Citrix(产品与版本待 NVD/厂商补充)
参考: [参考](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697390)

### FortiMail SQL注入未授权命令执行
[CVE-2026-126164](https://nvd.nist.gov/vuln/detail/CVE-2026-126164) | P0 立即处置 | 边界设备/VPN | CVSS 9.4 | 披露 2026-11-11 | 入库 2026-11-11
未授权攻击者经特制请求触发FortiMail SQL注入，可执行未授权代码或命令。
复现: 强烈推荐 — 未授权HTTP请求触发SQL注入；位于FortiMail Web接口 · 影响面: 邮件网关，常暴露公网
处置: 升级FortiMail至厂商修复版本；限制管理接口暴露
影响: Fortinet(产品与版本待 NVD/厂商补充)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-216)

### Ivanti CSA缺失认证致证书篡改
[CVE-2026-121683](https://nvd.nist.gov/vuln/detail/CVE-2026-121683) | P1 重点关注 | 边界设备/VPN | CVSS 9.4 | 披露 2026-11-10 | 入库 2026-11-11
远程未授权攻击者可访问CSA 5.0.8相关接口，增删任意受信任EPM Core证书，劫持信任链。
复现: 强烈推荐 — 直接调用CSA的EPM Core证书管理接口，不带认证即可增删证书 · 影响面: 安全运维边界设备，常暴露公网
处置: 升级Ivanti CSA修复版本，并审计EPM Core受信任证书列表
影响: Ivanti(产品与版本待 NVD/厂商补充)
参考: [参考](https://hub.ivanti.com/s/article/Security-Advisory-Ivanti-CSA-CVE-2026-121683?language=en_US)

### Teltonika RUTOS未授权命令执行
[CVE-2026-82104](https://nvd.nist.gov/vuln/detail/CVE-2026-82104) | P1 重点关注 | CVSS 9.4 | EPSS 0.4% | 披露 2026-10-30 | 入库 2026-10-31
未认证攻击者直接调用设备LUA函数绕过API校验，可在RUTOS/TSWOS设备上执行系统命令
复现: 强烈推荐 — 未授权直接调用设备LUA函数接口，绕过正常API流程执行系统命令 · 影响面: 蜂窝/工业路由设备，常暴露公网
处置: 升级至厂商修复版本；停止设备Web/API端口对内网外暴露
参考: [参考](https://www.teltonika-networks.com/support/security-centre?report=CVE-2026-82104)

### NetScaler Console认证绕过
[CVE-2026-120869](https://nvd.nist.gov/vuln/detail/CVE-2026-120869) | P1 重点关注 | 边界设备/VPN | CVSS 9.3 | 披露 2026-11-12 | 入库 2026-11-12
未认证攻击者可绕过认证访问受限资源，可能导致配置泄露或篡改。
复现: 强烈推荐 — 未授权访问Console管理Web接口，构造绕过路径访问受限资源 · 影响面: 边界VPN/网关管理设备，常暴露公网
处置: 升级至厂商修复版本，临时限制Console管理面访问
影响: Citrix(产品与版本待 NVD/厂商补充)
参考: [参考](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697320)

### FortiOS认证绕过可未授权利用
[CVE-2026-126253](https://nvd.nist.gov/vuln/detail/CVE-2026-126253) | P0 立即处置 | 边界设备/VPN | CVSS 9.3 | 披露 2026-11-11 | 入库 2026-11-11
未授权攻击者通过构造请求触发FortiOS认证绕过，并广播LSA。
复现: 强烈推荐 — 未授权向FortiOS发送构造请求触发认证绕过 · 影响面: 防火墙边界设备，常暴露
处置: 按Fortinet公告升级FortiOS修复版。
影响: Fortinet(产品与版本待 NVD/厂商补充)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-267)

### Secure Access 认证绕过改配置
[CVE-2026-116769](https://nvd.nist.gov/vuln/detail/CVE-2026-116769) | P1 重点关注 | CVSS 9.3 | 披露 2026-11-02 | 入库 2026-11-03
未认证攻击者可绕过认证，经服务器修改客户端安全设置，削弱终端防护。
复现: 强烈推荐 — 未认证调用服务器接口修改客户端安全设置，需确认客户端联动 · 影响面: 远程接入服务器，客户端策略被篡改
处置: 升级至 14.61 并核查客户端安全策略
参考: [参考](https://www.absolute.com/platform/security-information/vulnerability-archive/cve-2026-116769)

### Poste.io邮件服务命令注入RCE
[CVE-2026-127027](https://nvd.nist.gov/vuln/detail/CVE-2026-127027) | P1 重点关注 | CVSS 9.2 | 披露 2026-11-20 | 入库 2026-11-21
未认证攻击者向25端口发送恶意附件邮件即可在容器内以root执行任意命令，完全控制邮件服务器。
复现: 强烈推荐 — 入口：SMTP 25端口投递恶意附件；无需认证，触发root解包命令拼接。 · 影响面: 公网邮件服务器，常暴露25端口
处置: 升级至厂商修复版本；无法升级时限制25端口来源并禁用自动解包附件。
参考: [参考](https://cert.pl/en/posts/2026/11/CVE-2026-127027) · [参考](https://poste.io/)

### PHP-FPM请求走私致未授权RCE
[CVE-2026-129289](https://nvd.nist.gov/vuln/detail/CVE-2026-129289) | P1 重点关注 | CVSS 9.2 | 披露 2026-11-19 | 入库 2026-11-20
PoC 源码可用
未认证攻击者用单个畸形multipart请求走私到后端，伪造SCRIPT_FILENAME等参数执行任意PHP代码
复现: 强烈推荐 — 发送携带未读请求体的multipart请求，走私伪造SCRIPT_FILENAME/PHP_ADMIN_VALUE · 影响面: PHP-FPM Web中间件，全站后端通用
处置: 关注PHP-FPM修复版本并升级；临时限制未读请求体的multipart转发
PoC: [HOSTED-POWER/php_uploadprogress_guard 180★(有源码)](https://github.com/HOSTED-POWER/php_uploadprogress_guard)
参考: [参考](https://github.com/php/php-src/security/advisories/GHSA-qc49-hpvq-g2w6) · [参考](https://bugzilla.suse.com/show_bug.cgi?id=1290687) · [参考](https://github.com/anonaddy/docker/issues/465)

### Forti管理设备Oftp认证绕过
[CVE-2026-149136](https://nvd.nist.gov/vuln/detail/CVE-2026-149136) | P0 立即处置 | 边界设备/VPN | CVSS 9.1 | 披露 2026-12-09 | 入库 2026-12-10
未认证攻击者经构造oftp请求认证到FortiAnalyzer/FortiManager的oftp端口。
复现: 强烈推荐 — 入口：oftp端口；前置：未认证；关键：构造oftp认证请求 · 影响面: Forti管理设备 oftp 端口
处置: 升级FortiAnalyzer/FortiManager；限制oftp端口访问
影响: Fortinet(产品与版本待 NVD/厂商补充)
参考: [参考](https://fortiguard.fortinet.com/psirt/#7577)

### FortiAuth弱密码恢复绕过
[CVE-2026-149138](https://nvd.nist.gov/vuln/detail/CVE-2026-149138) | P0 立即处置 | 边界设备/VPN | CVSS 9.1 | 披露 2026-12-09 | 入库 2026-12-10
未认证攻击者利用弱密码恢复机制接管FortiAuthenticator用户账户。
复现: 强烈推荐 — 入口：忘记密码/恢复流程；前置：未认证；关键：恢复令牌与账户标识 · 影响面: FortiAuthenticator身份认证
处置: 升级FortiAuthenticator；收紧密码恢复流程与验证
影响: Fortinet(产品与版本待 NVD/厂商补充)
参考: [参考](https://fortiguard.fortinet.com/psirt/#8531)

### Shibboleth SAML签名绕过
[CVE-2026-145755](https://nvd.nist.gov/vuln/detail/CVE-2026-145755) | P1 重点关注 | 操作系统 | CVSS 9.1 | EPSS 0.4% | 披露 2026-12-06 | 入库 2026-12-07
未授权远程攻击者向默认启用的SAML 2 ECP端点提交伪造断言，绕过签名校验冒充用户。
复现: 强烈推荐 — 向默认启用的SAML 2 ECP端点提交伪造断言，利用签名校验缺陷。 · 影响面: SAML单点登录组件，常暴露公网
处置: 升级OpenSAML 3.3.2及SP 3.6.1；临时禁用ECP。
参考: [参考](https://codeberg.org/Shibboleth/cpp-opensaml/commit/ba8fb40945176567b50a01c77787f432ddb662cf) · [参考](https://shibboleth.net/community/advisories/secadv_20261130.txt)

### Oracle Java未认证远程高危
[CVE-2026-114820](https://nvd.nist.gov/vuln/detail/CVE-2026-114820) | P0 立即处置 | CVSS 9.1 | 披露 2026-10-24 | 入库 2026-10-24
有PoC
未认证远程攻击者经多协议或Web服务调用Java API，可攻陷受影响服务
复现: 强烈推荐 — 入口为使用受影响Java API的Web服务或多协议接口，未认证网络可达 · 影响面: Java运行时广泛部署，内网公网均暴露
处置: 应用Oracle最新CPU补丁，限制受影响Java服务网络暴露
影响: Oracle(产品与版本待 NVD/厂商补充)
PoC: [joedayz/cve-2026-114820-java-scan 0★(仅README)](https://github.com/joedayz/cve-2026-114820-java-scan)
参考: [参考](https://www.oracle.com/security-alerts/alert-cve-2026-114820.html)

### Oracle Java SE 未授权远程漏洞
[CVE-2026-91403](https://nvd.nist.gov/vuln/detail/CVE-2026-91403) | P0 立即处置 | CVSS 9.1 | 披露 2026-10-21 | 入库 2026-10-22
未授权远程攻击者经多协议调用受影响API，可完全攻陷Java SE与GraalVM
复现: 强烈推荐 — 按Oracle CPU组件说明，通过网络协议调用受影响API验证 · 影响面: Java运行时，服务器/桌面广泛部署
处置: 应用Oracle CPU补丁；限制不可信网络访问受影响API
影响: Oracle(产品与版本待 NVD/厂商补充)
参考: [参考](https://www.oracle.com/security-alerts/alert-cve-2026-91403.html)

### BDCOM路由器Boa认证绕过
[CVE-2026-105102](https://nvd.nist.gov/vuln/detail/CVE-2026-105102) | P1 重点关注 | OA/协同办公 | CVSS 8.8 | 披露 2026-12-04 | 入库 2026-12-04
未认证攻击者利用Boa Web接口认证缺陷下载含明文管理员凭据的完整设备配置
复现: 强烈推荐 — 未授权访问Boa Web配置下载接口 · 影响面: 边界路由器，管理面暴露
处置: 升级固件；限制Boa管理接口公网访问并更换管理员密码
参考: [参考](https://github.com/BlackHatExploitation/bdcom-router-vulns) · [参考](https://www.cve.org/CVERecord?id=CVE-2026-105108)

### FortiMail认证缺陷可越权操作隔离邮件
[CVE-2026-126160](https://nvd.nist.gov/vuln/detail/CVE-2026-126160) | P0 立即处置 | 边界设备/VPN | CVSS 8.2 | 披露 2026-11-11 | 入库 2026-11-11
未授权攻击者可构造隔离释放请求，越权释放或删除任意邮箱隔离邮件。
复现: 强烈推荐 — 未授权请求隔离释放接口，构造目标邮箱及消息ID参数 · 影响面: 邮件边界网关,常暴露公网
处置: 升级至厂商公告修复版本；限制隔离释放接口暴露
影响: Fortinet(产品与版本待 NVD/厂商补充)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-212)

### Mailu授权绕过泄露DKIM私钥
[CVE-2026-149986](https://nvd.nist.gov/vuln/detail/CVE-2026-149986) | P1 重点关注 | CVSS 7.5 | 披露 2026-12-11 | 入库 2026-12-11
未授权者借Nginx正则绕过/internal限制，读取DKIM私钥并伪造域名邮件
复现: 强烈推荐 — 未授权请求/internal/rspamd/vault/v1/dkim/api*绕过限制 · 影响面: 邮件服务器，DKIM私钥泄露
处置: 升级Mailu至2024.06.74+；修正Nginx /internal限制
参考: [参考](https://github.com/Mailu/Mailu/blob/2024.06.73/core/admin/mailu/internal/views/rspamd.py#L16-L37) · [参考](https://github.com/Mailu/Mailu/blob/2024.06.73/core/nginx/conf/nginx.conf#L268-L285) · [参考](https://github.com/Mailu/Mailu/commit/0f725391d7733468ebb56925ea362ba0ce4c99e0)

### FortiMail认证算法账户接管
[CVE-2026-126151](https://nvd.nist.gov/vuln/detail/CVE-2026-126151) | P1 重点关注 | 边界设备/VPN | CVSS 7.5 | 披露 2026-11-11 | 入库 2026-11-11
未认证远程攻击者可构造特制请求利用认证算法缺陷，接管账户。
复现: 强烈推荐 — 向认证接口发送特制请求，利用算法校验缺陷接管账户 · 影响面: 邮件系统，常暴露公网
处置: 升级FortiMail至厂商修复版本，排查异常登录
影响: Fortinet(产品与版本待 NVD/厂商补充)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-203)


## 值得复现

### ServiceNow AI Platform Unsafe Reflection Vulnerability
[CVE-2026-138442](https://nvd.nist.gov/vuln/detail/CVE-2026-138442) | P0 立即处置 | ERP/业务系统 | CVSS 10.0 | EPSS 1.6% | 披露 2026-12-17 | 入库 2026-12-23
🔥 KEV 在野利用,限期 2026-12-25
复现: 值得
影响: servicenow servicenow
参考: [厂商通告](https://support.servicenow.com/kb?id=kb_article_view&sysparm_article=KB3241765) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-138442)

### ADOdb SQL Injection Vulnerability
[CVE-2025-46337](https://nvd.nist.gov/vuln/detail/CVE-2025-46337) | P0 立即处置 | 操作系统 | CVSS 10.0 | EPSS 0.8% | 披露 2025-05-01 | 入库 2026-12-16
🔥 KEV 在野利用,限期 2026-12-19 | PoC 源码可用
复现: 值得
影响: adodb_project adodb <5.22.9
PoC: [Exploit-Index ADOdb/ADOdb(未验证)(有源码)](https://github.com/ADOdb/ADOdb) · [Exploit-Index ARPSyndicate/cve-scores(可信✓)(仅README)](https://github.com/ARPSyndicate/cve-scores) · [Exploit-Index fkie-cad/nvd-json-data-feeds(可信✓)](https://github.com/fkie-cad/nvd-json-data-feeds)
参考: [官方补丁](https://github.com/ADOdb/ADOdb/commit/11107d6d6e5160b62e05dff8a3a2678cf0e3a426) · [官方补丁](https://github.com/ADOdb/ADOdb/issues/1070) · [厂商通告](https://github.com/ADOdb/ADOdb/security/advisories/GHSA-8x27-jwjr-8545)

### Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software Heap-based Buffer Overflow Vulnerability
[CVE-2026-131524](https://nvd.nist.gov/vuln/detail/CVE-2026-131524) | P0 立即处置 | 网络设备 | CVSS 10.0 | 披露 2026-12-16 | 入库 2026-12-16
🔥 KEV 在野利用,限期 2026-12-19 | 有PoC
复现: 值得
影响: cisco adaptive_security_appliance_software、cisco secure_firewall_threat_defense
PoC: [Sable-Research/CVE-2026-131524-Private-Module 3★(仅README)](https://github.com/Sable-Research/CVE-2026-131524-Private-Module) · [pjcampbe11/asaftd-vpn-detection 2★(仅README)](https://github.com/pjcampbe11/asaftd-vpn-detection)
参考: [厂商通告](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-rce-r4rHZ4QV) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-131524)

### SAP NetWeaver AS ABAP and ABAP Platform Improper Verification of Cryptographic Signature Vulnerability
[CVE-2026-120017](https://nvd.nist.gov/vuln/detail/CVE-2026-120017) | P0 立即处置 | OA/协同办公 | CVSS 10.0 | EPSS 0.4% | 披露 2026-11-10 | 入库 2026-11-10
🔥 KEV 在野利用,限期 2026-12-19 | PoC 源码可用
复现: 值得
PoC: [foxcornlab/sap-patchday-scanner 2★(有源码)](https://github.com/foxcornlab/sap-patchday-scanner)
参考: [参考](https://me.sap.com/notes/3849308) · [参考](https://url.sap/sapsecuritypatchday)

### WSO2 Multiple Products Path Traversal Vulnerability 
[CVE-2026-5430](https://nvd.nist.gov/vuln/detail/CVE-2026-5430) | P0 立即处置 | CVSS 10.0 | EPSS 0.6% | 披露 2026-08-06 | 入库 2026-09-29
🔥 KEV 在野利用,限期 2026-09-27 | PoC 源码可用
复现: 值得
影响: wso2 api_control_plane >=4.5.0 <4.5.0.58; wso2 api_control_plane >=4.6.0 <4.6.0.22
PoC: [abraxas/CVE-2026-5430 1★(有源码)](https://github.com/abraxas/CVE-2026-5430) · [HORKimhab/CVE-2026-5430 0★(仅README)](https://github.com/HORKimhab/CVE-2026-5430)
参考: [厂商通告](https://security.docs.wso2.com/en/latest/security-announcements/security-advisories/2026/WSO2-2026-5328/)

### Mitel MiCollab and MiVoice Unrestricted Upload of File with Dangerous Type Vulnerability
[CVE-2026-146868](https://nvd.nist.gov/vuln/detail/CVE-2026-146868) | P0 立即处置 | CVSS 9.9 | 披露 2026-12-18 | 入库 2026-12-18
🔥 KEV 在野利用,限期 2026-12-21
复现: 值得
参考: [参考](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015)

### Veeam Service Provider Console Path Traversal Vulnerability
[CVE-2026-58072](https://nvd.nist.gov/vuln/detail/CVE-2026-58072) | P0 立即处置 | CVSS 9.9 | EPSS 0.5% | 披露 2026-08-04 | 入库 2026-12-16
🔥 KEV 在野利用,限期 2026-12-19
复现: 值得
影响: veeam veeam_service_provider_console >=9.0.0.29555 <9.3.0.35057
参考: [厂商通告](https://www.veeam.com/kb4893) · [参考](https://csirt.regione.toscana.it/impiego-di-agenti-di-ia-in-campagne-di-compromissione-automatizzate-bl01-261123-csirt-ita/) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-58072)

### VeloCloud编排器SQL注入可远程利用
[CVE-2026-114625](https://nvd.nist.gov/vuln/detail/CVE-2026-114625) | P0 立即处置 | CVSS 9.9 | EPSS 0.6% | 披露 2026-10-22 | 入库 2026-10-23
🔥 KEV 在野利用,限期 2026-10-26
远程攻击者可通过对外接口注入SQL，访问内部特权功能，危及编排器及其管理数据的机密性、完整性与可用性
复现: 值得 — 针对on-prem VCO对外接口构造SQL注入参数验证，需自建实例 · 影响面: SD-WAN编排器，内网管理面核心设备
处置: 升级至5.2.3.18或6.1.3.10以上，并限制VCO管理接口公网暴露
影响: arista velocloud_orchestrator >=5.2.0 <5.2.3.18; arista velocloud_orchestrator >=6.1.0 <6.1.3.10
参考: [厂商通告](https://www.arista.com/en/support/advisories-notices/security-advisory/24838-security-advisory-0199) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-114625)

### Barracuda Email Security Gateway OS Command Injection Vulnerability
[CVE-2026-151754](https://nvd.nist.gov/vuln/detail/CVE-2026-151754) | P0 立即处置 | CVSS 9.8 | EPSS 1.1% | 披露 2026-12-16 | 入库 2026-12-18
🔥 KEV 在野利用,限期 2026-12-20 | 有PoC
复现: 值得
影响: barracuda email_security_gateway_300_firmware <9.4.0.033; barracuda email_security_gateway_400_firmware <9.4.0.033
PoC: [Exploit-Index mandiant/Vulnerability-Disclosures(未验证)(仅README)](https://github.com/mandiant/Vulnerability-Disclosures)
参考: [参考](https://github.com/mandiant/Vulnerability-Disclosures/blob/master/2026/MNDT-2026-0059.md) · [厂商通告](https://trust.barracuda.com/security/cve-2026-151754) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-151754)

### Fortinet FortiWeb Path Traversal Vulnerability
[CVE-2026-142383](https://nvd.nist.gov/vuln/detail/CVE-2026-142383) | P0 立即处置 | 边界设备/VPN | CVSS 9.8 | EPSS 2.5% | 披露 2026-12-09 | 入库 2026-12-10
🔥 KEV 在野利用,限期 2026-12-19 | PoC 源码可用
复现: 值得
影响: fortinet fortiweb >=7.4.10 <7.4.14; fortinet fortiweb >=7.6.5 <7.6.10
PoC: [Exploit-Index I3IT/CVE-2026-142383_FG-IR-26-280(未验证)(有源码)](https://github.com/I3IT/CVE-2026-142383_FG-IR-26-280) · [Exploit-Index achrafzaryouh/CVE-2026-142383(未验证)(有源码)](https://github.com/achrafzaryouh/CVE-2026-142383) · [Exploit-Index pouyadarabi/CVE-2026-142383(未验证)](https://github.com/pouyadarabi/CVE-2026-142383)
参考: [厂商通告](https://fortiguard.fortinet.com/psirt/#7607) · [参考](https://lava.security/blog/fortiweb-cve-2026-142383-exploited-in-the-wild) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-142383)

### Apache HTTP Server Improper Encoding or Escaping of Output Vulnerability
[CVE-2024-38474](https://nvd.nist.gov/vuln/detail/CVE-2024-38474) | P0 立即处置 | Web中间件 | CVSS 9.8 | EPSS 2.5% | 披露 2024-07-01 | 入库 2026-12-16
🔥 KEV 在野利用,限期 2026-12-19 | PoC 源码可用 | 开源,可源码审计复现
复现: 值得
影响: apache http_server >=2.4.0 <2.4.60
PoC: [Exploit-Index GhostTroops/TOP(未验证)(有源码)](https://github.com/GhostTroops/TOP) · [Exploit-Index MizoxXXx/PoC_cryptonic(未验证)(仅README)](https://github.com/MizoxXXx/PoC_cryptonic) · [Exploit-Index NeoOniX/5ATTACK(未验证)](https://github.com/NeoOniX/5ATTACK)
参考: [厂商通告](https://httpd.apache.org/security/vulnerabilities_24.html) · [参考](https://security.netapp.com/advisory/ntap-20240712-0001/) · [参考](http://www.openwall.com/lists/oss-security/2024/07/01/7)

### Veeam Service Provider Console Authentication Bypass Using an Alternate Path or Channel Vulnerability
[CVE-2026-58073](https://nvd.nist.gov/vuln/detail/CVE-2026-58073) | P0 立即处置 | CVSS 9.8 | EPSS 0.3% | 披露 2026-08-04 | 入库 2026-12-16
🔥 KEV 在野利用,限期 2026-12-19 | PoC 源码可用
复现: 值得
影响: veeam veeam_service_provider_console >=9.0.0.29555 <9.3.0.35057
PoC: [BishopFox/CVE-2026-58073-check 2★(有源码)](https://github.com/BishopFox/CVE-2026-58073-check)
参考: [厂商通告](https://www.veeam.com/kb4893) · [参考](https://csirt.regione.toscana.it/impiego-di-agenti-di-ia-in-campagne-di-compromissione-automatizzate-bl01-261123-csirt-ita/) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-58073)

### Zyxel Multiple Firewalls Improper Authentication Vulnerability
[CVE-2022-0342](https://nvd.nist.gov/vuln/detail/CVE-2022-0342) | P0 立即处置 | 网络设备 | CVSS 9.8 | EPSS 94.9% | 披露 2022-03-28 | 入库 2026-12-17
🔥 KEV 在野利用,限期 2026-12-19 | 有PoC
复现: 值得
影响: zyxel usg40_firmware >=4.20 <4.71; zyxel usg40w_firmware >=4.20 <4.71
PoC: [Exploit-Index 0xor0ne/awesome-list(未验证)(仅README)](https://github.com/0xor0ne/awesome-list) · [Exploit-Index ARPSyndicate/cvemon(可信✓)(仅README)](https://github.com/ARPSyndicate/cvemon) · [Exploit-Index Jalexander798/JA_Tools-Cybersecurity-Resource-2(未验证)](https://github.com/Jalexander798/JA_Tools-Cybersecurity-Resource-2)
参考: [厂商通告](https://www.zyxel.com/support/Zyxel-security-advisory-for-authentication-bypass-vulnerability-of-firewalls.shtml) · [参考](https://www.acn.gov.it/portale/w/impiego-di-agenti-di-ia-in-campagne-di-compromissione-automatizzate) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2022-0342)

### Broadcom VMware vCenter Server Improper Authentication Vulnerability
[CVE-2026-123903](https://nvd.nist.gov/vuln/detail/CVE-2026-123903) | P0 立即处置 | 容器/虚拟化 | CVSS 9.8 | EPSS 20.7% | 披露 2026-11-26 | 入库 2026-11-27
🔥 KEV 在野利用,限期 2026-12-18 | PoC 源码可用
复现: 值得
影响: vmware cloud_foundation >=5.0 <5.2.5; vmware telco_cloud_platform >=3.0 <=5.2
PoC: [Exploit-Index Hann1bl3L3ct3r/CVE-2026-123903(未验证)(有源码)](https://github.com/Hann1bl3L3ct3r/CVE-2026-123903)
参考: [厂商通告](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39626) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-123903) · [参考](https://www.hivepro.com/threat-advisory/ai-driven-actor-hijacks-vcenter-sso-via-cve-2026-123903)

### ONLYOFFICE Workspace Insufficient Verification of Data Authenticity Vulnerability
[CVE-2026-142119](https://nvd.nist.gov/vuln/detail/CVE-2026-142119) | P0 立即处置 | OA/协同办公 | CVSS 9.8 | EPSS 5.9% | 披露 2026-12-07 | 入库 2026-12-16
🔥 KEV 在野利用,限期 2026-12-18 | PoC 源码可用 | 开源,可源码审计复现
复现: 值得
影响: onlyoffice onlyoffice <12.9.0
PoC: [Exploit-Index himfatihoner/CVE-2026-142119(未验证)(有源码)](https://github.com/himfatihoner/CVE-2026-142119)
参考: [参考](https://www.onlyoffice.com/blog/2026/11/onlyoffice-workspace-12-9) · [参考](https://barricadecyber.com/onlyoffice-community-server-viewstate-rce/) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-142119)

### .NET Framework 代码注入RCE
[CVE-2026-142748](https://nvd.nist.gov/vuln/detail/CVE-2026-142748) | P0 立即处置 | CVSS 9.8 | EPSS 9.2% | 披露 2026-12-08 | 入库 2026-12-09
🔥 KEV 在野利用,限期 2026-12-12 | PoC 源码可用
未授权攻击者可通过网络触发.NET Framework代码求值缺陷，在承载应用进程中执行任意代码。
复现: 值得 — 入口依赖具体承载应用与调用点，需先核对受影响版本 · 影响面: 海量Windows应用运行时，影响面广
处置: 尽快安装微软最新月度安全更新修复.NET Framework
影响: Microsoft(产品与版本待 NVD/厂商补充)
PoC: [Exploit-Index 0x0asif/CVE-2026-142748(未验证)(有源码)](https://github.com/0x0asif/CVE-2026-142748) · [Exploit-Index Scorp10N/iis-fortigate-ips-signatures(未验证)(有源码)](https://github.com/Scorp10N/iis-fortigate-ips-signatures) · [Exploit-Index dinosn/CVE-2026-142748(未验证)](https://github.com/dinosn/CVE-2026-142748)
参考: [参考](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) · [参考](https://nemesiis.org) · [参考](https://www.aikido.dev/blog/nemesiis)

### Rejetto HFS 弱随机数密钥伪造
[CVE-2026-61500](https://nvd.nist.gov/vuln/detail/CVE-2026-61500) | P0 立即处置 | CVSS 9.8 | EPSS 2.3% | 披露 2026-07-13 | 入库 2026-12-01
🔥 KEV 在野利用,限期 2026-12-03 | PoC 源码可用
未认证攻击者观测登录时泄露的 Math.random 输出，重建随机序列预测会话签名密钥，伪造 Cookie 绕过登录。
复现: 值得 — 调用登录接口获取 Math.random 输出序列，推算 Cookie 签名密钥 · 影响面: 常暴露公网的文件分享服务，易被接管
处置: 升级到 3.2.0 之后的官方修复版本；临时限制登录接口对外暴露
PoC: [Exploit-Index aramosf/CVE-2026-61500(未验证)(有源码)](https://github.com/aramosf/CVE-2026-61500)
参考: [参考](https://github.com/rejetto/hfs/releases/tag/v3.2.1) · [参考](https://www.vulncheck.com/advisories/rejetto-hfs-session-forgery-via-predictable-signing-key) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-61500)

### Drupal核心关键功能缺失认证
[CVE-2026-132165](https://nvd.nist.gov/vuln/detail/CVE-2026-132165) | P0 立即处置 | CMS | CVSS 9.8 | EPSS 8.4% | 披露 2026-11-26 | 入库 2026-11-28
🔥 KEV 在野利用,限期 2026-11-27 | PoC 源码可用 | 开源,可源码审计复现
远程未授权攻击者可访问缺失鉴权的关键功能路由,绕过访问控制并完全控制站点
复现: 值得 — 未授权访问核心关键功能路由,定位缺失鉴权的控制器方法 · 影响面: 通用CMS核心,互联网站点广泛部署
处置: 立即升级Drupal核心至最新修复版本,并复核关键功能访问控制
影响: drupal drupal <10.6.22; drupal drupal >=11.0.0 <11.3.22
PoC: [Exploit-Index ashrafzaryouh/CVE-2026-132165(未验证)(仅README)](https://github.com/ashrafzaryouh/CVE-2026-132165) · [Exploit-Index lxdwnpiper/CVE-2026-132165-Drupal(未验证)(有源码)](https://github.com/lxdwnpiper/CVE-2026-132165-Drupal) · [Exploit-Index malloryai/cve-2026-132165-drupal-installer-check(未验证)](https://github.com/malloryai/cve-2026-132165-drupal-installer-check)
参考: [厂商通告](https://www.drupal.org/sa-core-2026-017) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-132165)

### Drupal核心异常条件校验缺失致强制浏览
[CVE-2026-136716](https://nvd.nist.gov/vuln/detail/CVE-2026-136716) | P0 立即处置 | CMS | CVSS 9.8 | EPSS 1.2% | 披露 2026-11-26 | 入库 2026-11-27
🔥 KEV 在野利用,限期 2026-11-30 | PoC 源码可用 | 开源,可源码审计复现
未认证攻击者可构造请求绕过异常条件检查，直接访问受限路径与资源，影响多个核心版本
复现: 值得 — 直接请求受限路径或文件，验证是否绕过异常条件校验 · 影响面: 开源CMS核心，互联网站点广泛部署
处置: 升级Drupal核心至官方修复版本，或临时限制敏感路径直接访问
影响: drupal drupal <10.6.23; drupal drupal >=11.0.0 <11.3.23
PoC: [googlesky/CVE-2026-136716 0★(有源码)](https://github.com/googlesky/CVE-2026-136716) · [foxcornlab/drupal-installer-scanner 0★(有源码)](https://github.com/foxcornlab/drupal-installer-scanner)
参考: [厂商通告](https://www.drupal.org/sa-core-2026-019) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-136716)

### Juniper SSC命令注入可root执行
[CVE-2026-103406](https://nvd.nist.gov/vuln/detail/CVE-2026-103406) | P0 立即处置 | 网络设备 | CVSS 9.8 | EPSS 0.9% | 披露 2026-10-28 | 入库 2026-10-28
🔥 KEV 在野利用,限期 2026-11-28 | PoC 源码可用
远程攻击者构造恶意salt minion ID，在Conductor上以root权限执行任意命令
复现: 值得 — AutomatedProvisioner接收salt minion ID，注入shell元字符 · 影响面: SD-WAN控制器/编排节点，多在内网
处置: 升级至7.0.5-14-LTS或7.1.7-15-STS
影响: juniper session_smart_conductor <7.0.5-14-lts; juniper session_smart_conductor >=7.1.0-50r1 <7.1.7-15-sts
PoC: [Sable-Research/CVE-2026-103406-Analysis 1★(仅README)](https://github.com/Sable-Research/CVE-2026-103406-Analysis) · [Frostmoon39206/CVE-2026-103406-PoC 0★(有源码)](https://github.com/Frostmoon39206/CVE-2026-103406-PoC)
参考: [厂商通告](https://supportportal.juniper.net/JSA112183) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-103406)

### Apache Roller XML-RPC反序列化未授权RC
[CVE-2026-129448](https://nvd.nist.gov/vuln/detail/CVE-2026-129448) | P0 立即处置 | CVSS 9.8 | EPSS 1.2% | 披露 2026-11-17 | 入库 2026-11-17
🔥 KEV 在野利用,限期 2026-11-23 | 有PoC | 开源,可源码审计复现
未认证攻击者向 XML-RPC 端点提交恶意厂商扩展类型，反序列化执行任意代码
复现: 值得 — 未授权 XML-RPC 端点提交 vendor 扩展类型的恶意序列化数据 · 影响面: 开源博客/内容平台，常暴露公网
处置: 升级至 6.1.5，或关闭/限制 XML-RPC 端点访问
影响: apache roller >=4.0 <6.1.5
PoC: [Exploit-Index Yanixos/APACHE-CVE-2026-129448(未验证)(仅README)](https://github.com/Yanixos/APACHE-CVE-2026-129448)
参考: [官方补丁](https://github.com/apache/roller/pull/171) · [厂商通告](https://lists.apache.org/thread.html/lnz4s26tv6hdo03wngtdbpfj4hg4gtds) · [参考](https://lists.apache.org/thread/cc0jck13nb9vvcmzxzwotr6n16mx28z9)

### Apache Axis反序列化RCE
[CVE-2026-90436](https://nvd.nist.gov/vuln/detail/CVE-2026-90436) | P0 立即处置 | 视频监控 | CVSS 9.8 | EPSS 1.1% | 披露 2026-11-06 | 入库 2026-11-19
🔥 KEV 在野利用,限期 2026-11-21 | PoC 源码可用
未认证远程攻击者发送恶意SOAP故障，配合类路径可用类执行代码
复现: 值得 — 向Axis SOAP端点发恶意fault，需类路径有可用类 · 影响面: SOAP中间件，常暴露内网或公网
处置: 暂无官方修复，停用Axis 1.x或限制SOAP端点访问
影响: Apache(产品与版本待 NVD/厂商补充)
PoC: [Exploit-Index dinosn/axis-cve-2026-90436-lab-poc(未验证)(有源码)](https://github.com/dinosn/axis-cve-2026-90436-lab-poc) · [Exploit-Index fixedbyreboot/CVE-2026-90436-POC(未验证)(有源码)](https://github.com/fixedbyreboot/CVE-2026-90436-POC)
参考: [参考](https://github.com/apache/axis-axis1-java/commit/41f3b4e8d04e310ca81f86b92630ab2c11d608bd) · [参考](https://lists.apache.org/thread.html/8slf0j9gz35z56t0glt5h0ncwlbn4bdz) · [参考](http://www.openwall.com/lists/oss-security/2026/11/06/12)

### Synology DSM输出编码缺陷RCE
[CVE-2024-10441](https://nvd.nist.gov/vuln/detail/CVE-2024-10441) | P0 立即处置 | NAS/存储 | CVSS 9.8 | EPSS 1.3% | 披露 2025-03-19 | 入库 2026-11-19
🔥 KEV 在野利用,限期 2026-11-21 | 有PoC
远程未授权攻击者可经管理面触发插件守护进程输出编码缺陷，执行任意代码
复现: 值得 — 未授权访问DSM/BeeStation管理面，触发插件守护进程输出编码缺陷 · 影响面: NAS存储设备，管理面常暴露公网
处置: 升级DSM至7.2.2-72806-1、BeeStation至1.1-65374
影响: synology diskstation_manager >=7.2 <7.2-64570-4; synology diskstation_manager >=7.2.1-69057 <7.2.1-69057-6
PoC: [Exploit-Index Ntn10/cve-2024-10441-synology-rce(未验证)(仅README)](https://github.com/Ntn10/cve-2024-10441-synology-rce) · [Exploit-Index hazzzein/CVE-2024-10441(未验证)](https://github.com/hazzzein/CVE-2024-10441) · [Exploit-Index nomi-sec/PoC-in-GitHub(未验证)](https://github.com/nomi-sec/PoC-in-GitHub)
参考: [厂商通告](https://www.synology.com/en-global/security/advisory/Synology_SA_24_20) · [厂商通告](https://www.synology.com/en-global/security/advisory/Synology_SA_24_23) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2024-10441)

### PHP内存耗尽长跳转UAF致RCE
[CVE-2026-109618](https://nvd.nist.gov/vuln/detail/CVE-2026-109618) | P0 立即处置 | 安全设备 | CVSS 9.8 | EPSS 100.0% | 披露 2026-10-21 | 入库 2026-10-22
🔥 KEV 在野利用,限期 2026-10-29 | PoC 源码可用 | 开源,可源码审计复现
远程攻击者构造内存耗尽场景触发longjmp跳出上下文，遗留全局状态指向已释放内存，已在野利用并可能执行代码
复现: 值得 — 触发OOM使longjmp中止请求处理，随后访问残留全局状态；可审计源码构造PoC · 影响面: PHP-FPM/Apache模块，互联网暴露面广
处置: 升级到 8.2.35 或 8.3.36 及以上版本，收紧请求内存上限并监控OOM异常
影响: php php >=7.3.0 <8.2.35; php php >=8.3.0 <8.3.36
PoC: [ikow/php2shell-poc 1834★(仅README)](https://github.com/ikow/php2shell-poc) · [eness/php2shell-CVE-2026-109618-CVE-2026-109619-PoC 1019★(有源码)](https://github.com/eness/php2shell-CVE-2026-109618-CVE-2026-109619-PoC)
参考: [厂商通告](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w) · [参考](http://www.openwall.com/lists/oss-security/2026/10/21/6) · [参考](http://www.openwall.com/lists/oss-security/2026/10/23/5)

### BeyondTrust 认证欺骗致文件操作
[CVE-2026-102764](https://nvd.nist.gov/vuln/detail/CVE-2026-102764) | P0 立即处置 | CVSS 9.8 | EPSS 0.6% | 披露 2026-10-15 | 入库 2026-10-16
🔥 KEV 在野利用,限期 2026-10-19 | 有PoC
未授权攻击者可伪造内部组件消息来源，在远程支持设备上执行文件操作，已被在野利用。
复现: 值得 — 伪造内部组件消息来源，触发设备上的文件操作 · 影响面: 远程支持管理设备，常暴露公网
处置: 升级至 26.2.3 之后的官方修复版本，并限制设备公网暴露
影响: beyondtrust remote_support <=26.2.3
PoC: [Worthes/CVE-2026-102764-Proof-of-concept 0★(仅README)](https://github.com/Worthes/CVE-2026-102764-Proof-of-concept)
参考: [参考](https://beyondtrustcorp.service-now.com/csm?id=csm_kb_article&sysparm_article=KB0024066) · [参考](https://nvd.nist.gov/vuln/detail/CVE-2026-102764) · [厂商通告](https://www.beyondtrust.com/blog/entry/bt26-05)

### Citrix NetScaler Improper Input Validation Vulnerability
[CVE-2026-88771](https://nvd.nist.gov/vuln/detail/CVE-2026-88771) | P0 立即处置 | 边界设备/VPN | CVSS 9.8 | EPSS 1.1% | 披露 2026-09-27 | 入库 2026-09-29
🔥 KEV 在野利用,限期 2026-09-30 | PoC 源码可用
复现: 值得
影响: citrix netscaler_application_delivery_controller >=13.1 <13.1-64.23; citrix netscaler_application_delivery_controller >=13.1 <13.1.37.279
PoC: [securekomodo/citrixInspector 96★(有源码)](https://github.com/securekomodo/citrixInspector) · [watchtowrlabs/watchTowr-vs-Citrix-Netscaler-CVE-2026-88771 23★(有源码)](https://github.com/watchtowrlabs/watchTowr-vs-Citrix-Netscaler-CVE-2026-88771)
参考: [厂商通告](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697096)

### Cisco Catalyst SD-WAN Manager Hex Encoding Vulnerability
[CVE-2026-76504](https://nvd.nist.gov/vuln/detail/CVE-2026-76504) | P0 立即处置 | 网络设备 | CVSS 9.8 | EPSS 1.6% | 披露 2026-09-30 | 入库 2026-10-01
🔥 KEV 在野利用,限期 2026-10-03 | 有PoC
复现: 值得
影响: cisco catalyst_sd-wan_manager <20.9.10.1; cisco catalyst_sd-wan_manager >=20.12 <20.12.8.2
PoC: [ShadowForge-Cyber/CVE-2026-76504-Proof-of-concept 2★(仅README)](https://github.com/ShadowForge-Cyber/CVE-2026-76504-Proof-of-concept)
参考: [厂商通告](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sdwan-webauth-xr8beuuU)

### Fortinet FortiMail Path Traversal Vulnerability
[CVE-2026-104286](https://nvd.nist.gov/vuln/detail/CVE-2026-104286) | P0 立即处置 | 边界设备/VPN | CVSS 9.8 | EPSS 2.2% | 披露 2026-10-01 | 入库 2026-10-02
🔥 KEV 在野利用,限期 2026-10-04 | 有PoC
复现: 值得
影响: fortinet fortimail >=7.2.0 <=7.4.8; fortinet fortimail >=7.6.0 <=7.6.6
PoC: [ShadowForge-Cyber/CVE-2026-104286-POC 0★(仅README)](https://github.com/ShadowForge-Cyber/CVE-2026-104286-POC) · [techupdate24/fortimail-zero-day-cve-2026-104286 0★(仅README)](https://github.com/techupdate24/fortimail-zero-day-cve-2026-104286)
参考: [厂商通告](https://fortiguard.fortinet.com/psirt/FG-IR-26-175)

### Zammad GmbH Zammad Session Fixation Vulnerability
[CVE-2026-102489](https://nvd.nist.gov/vuln/detail/CVE-2026-102489) | P0 立即处置 | 容器/虚拟化 | CVSS 9.8 | EPSS 1.4% | 披露 2026-09-30 | 入库 2026-10-03
🔥 KEV 在野利用,限期 2026-10-05 | 开源,可源码审计复现
复现: 值得
影响: zammad zammad >=6.3.0 <6.5.4; zammad zammad >=7.0.0 <=7.1.3

### Ping Identity PingAM Incomplete List of Disallowed Inputs Vulnerability
[CVE-2026-133146](https://nvd.nist.gov/vuln/detail/CVE-2026-133146) | P0 立即处置 | CVSS 9.5 | 披露 2026-12-17 | 入库 2026-12-18
🔥 KEV 在野利用,限期 2026-12-20
复现: 值得
参考: [参考](https://product-downloads.pingidentity.com/browse/am/all/productId:am) · [参考](https://support.pingidentity.com/s/article/SECADV202609-Privilege-Escalation-through-Self-Service-Registration-in-PingAM-and-ForgeOps-Platform-deployments) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-133146)

### Movable Type未授权代码注入
[CVE-2026-139968](https://nvd.nist.gov/vuln/detail/CVE-2026-139968) | P0 立即处置 | CVSS 9.3 | EPSS 9.4% | 披露 2026-12-23 | 入库 2026-12-31
🔥 KEV 在野利用,限期 2026-12-31 | PoC 源码可用
远程未认证攻击者注入Perl代码，在Movable Type服务端执行任意代码
复现: 值得 — 未授权访问代码注入入口并提交恶意Perl代码，具体接口待核实 · 影响面: 老牌CMS，常用于企业站点
处置: 升级至2.21或更高版本，限制发布与管理接口访问
影响: sixapart movable_type <2.21; sixapart movable_type <2.21
PoC: [Exploit-Index Christbowel/movabletype2shell(未验证)(有源码)](https://github.com/Christbowel/movabletype2shell)
参考: [参考](https://jvn.jp/en/jp/JVN87281170/) · [厂商通告](https://movabletype.org/news/2026/12/mt-933-released.html) · [厂商通告](https://www.sixapart.jp/movabletype/news/2026/12/22-1100.html)

### Six Apart Movable Type OS Command Injection Vulnerability
[CVE-2026-125615](https://nvd.nist.gov/vuln/detail/CVE-2026-125615) | P0 立即处置 | CVSS 9.3 | EPSS 26.4% | 披露 2026-12-01 | 入库 2026-12-01
🔥 KEV 在野利用,限期 2026-12-26 | PoC 源码可用
复现: 值得
PoC: [Exploit-Index Augmaster/POC-CVE-2026-125615(未验证)(有源码)](https://github.com/Augmaster/POC-CVE-2026-125615)
参考: [参考](https://jvn.jp/en/jp/JVN47533099/) · [参考](https://jvn.jp/en/jp/JVN73624238/) · [参考](https://movabletype.org/news/2026/12/mt-932-released.html)

### Exchange 未授权XSS伪造攻击
[CVE-2026-145693](https://nvd.nist.gov/vuln/detail/CVE-2026-145693) | P0 立即处置 | 邮件系统 | CVSS 9.3 | 披露 2026-12-07 | 入库 2026-12-08
🔥 KEV 在野利用,限期 2026-12-10 | PoC 源码可用
未授权攻击者经网络向Exchange页面注入恶意脚本，可冒充受害者身份执行操作并窃取邮件数据。
复现: 值得 — OWA/ECP未授权页面参数注入脚本，需受害者浏览器触发 · 影响面: 公网邮件系统，凭据与邮箱数据入口
处置: 尽快安装微软官方补丁，收紧OWA/ECP暴露面并加WAF规则
影响: microsoft exchange_server_subscription_edition <=15.02.2562.057
PoC: [AmesianX/CVE-2026-145693-poc 0★(有源码)](https://github.com/AmesianX/CVE-2026-145693-poc) · [ubitquity/cve-2026-145693-exchange-virtual-patch 0★(仅README)](https://github.com/ubitquity/cve-2026-145693-exchange-virtual-patch)
参考: [厂商通告](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145693) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-145693)

### Node.js Brotli解码溢出可RCE
[CVE-2026-111497](https://nvd.nist.gov/vuln/detail/CVE-2026-111497) | P0 立即处置 | CVSS 9.2 | EPSS 55.5% | 披露 2026-10-22 | 入库 2026-10-27
🔥 KEV 在野利用,限期 2026-11-10 | PoC 源码可用
远程未认证攻击者提交特制Brotli流，可致内存破坏甚至RCE
复现: 值得 — 向Brotli解压入口提交特制压缩流 · 影响面: Node.js服务，广泛部署
处置: 升级Node.js/Brotli至修复版本
影响: Node.js(产品与版本待 NVD/厂商补充)
PoC: [assetnote/node2shell-scanner 74★(有源码)](https://github.com/assetnote/node2shell-scanner) · [dimasma0305/CVE-2026-111497-POC 61★(有源码)](https://github.com/dimasma0305/CVE-2026-111497-POC)
参考: [参考](https://github.com/andybalholm/brotli/releases/tag/v1.2.7) · [参考](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases#nodejs-brotli-decoder-out-of-bounds-write-permits-remote-code-execution-cve-2026-111497---high) · [参考](http://www.openwall.com/lists/oss-security/2026/10/23/25)

### Collabora命令注入可远程执行代码
[CVE-2026-110447](https://nvd.nist.gov/vuln/detail/CVE-2026-110447) | P0 立即处置 | CVSS 9.2 | EPSS 1.2% | 披露 2026-10-14 | 入库 2026-10-14
🔥 KEV 在野利用,限期 2026-10-26 | PoC 源码可用
攻击者可在CODE服务未运行时经proxy.php注入系统命令，远程执行代码控制Nextcloud服务器
复现: 值得 — 先使CODE服务停止，再向proxy.php提交命令注入参数 · 影响面: Nextcloud协作文档组件，常暴露公网
处置: 升级至26.4.303以上，或临时停用内置CODE服务
PoC: [adriyansyah-mf/cve-2026-110447 0★(有源码)](https://github.com/adriyansyah-mf/cve-2026-110447) · [sstrobl-osm/php2shell-tools 0★(有源码)](https://github.com/sstrobl-osm/php2shell-tools)
参考: [参考](https://github.com/CollaboraOnline/richdocumentscode/issues/354) · [参考](https://help.nextcloud.com/t/to-collabora-built-in-user-update-asap/250516) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-110447)

### HX Console认证绕过致任意上传
[CVE-2026-107105](https://nvd.nist.gov/vuln/detail/CVE-2026-107105) | P0 立即处置 | CVSS 9.1 | EPSS 0.8% | 披露 2026-12-14 | 入库 2026-12-31
🔥 KEV 在野利用,限期 2027-01-02
未认证远程攻击者构造数据绕过全部授权，向安全内容更新目录上传任意文件
复现: 值得 — 未授权访问HX控制台，构造数据绕过授权上传文件至更新目录 · 影响面: 终端安全管理平台，内网高价值
处置: 升级至修复版本，限制HX控制台访问并校验上传目录
影响: trellix endpoint_security_hx_server <=10.0.5
参考: [参考](https://support.trellix.com/s/article/000015975) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-107105)

### Quantum CatDV Server Missing Authentication for Critical Function Vulnerability
[CVE-2026-156441](https://nvd.nist.gov/vuln/detail/CVE-2026-156441) | P0 立即处置 | CVSS 9.1 | EPSS 0.8% | 披露 2026-12-21 | 入库 2026-12-23
🔥 KEV 在野利用,限期 2026-12-26 | PoC 源码可用
复现: 值得
PoC: [foxcornlab/catdv-scanner 0★(有源码)](https://github.com/foxcornlab/catdv-scanner)
参考: [参考](https://www.quantum.com/en/service-support/downloads-and-firmware/catdv/) · [参考](https://www.quantum.com/en/service-support/security-bulletins/) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-156441)

### Vercel Next.js Improper Authorization Vulnerability
[CVE-2025-29927](https://nvd.nist.gov/vuln/detail/CVE-2025-29927) | P0 立即处置 | Web框架 | CVSS 9.1 | EPSS 99.2% | 披露 2025-03-21 | 入库 2026-12-16
🔥 KEV 在野利用,限期 2026-12-19 | PoC 源码可用
复现: 值得
影响: vercel next.js >=11.1.4 <12.3.5; vercel next.js >=13.0.0 <13.5.9
PoC: [Exploit-Index 0xMarcio/cve(未验证)(仅README)](https://github.com/0xMarcio/cve) · [Exploit-Index 0xPThree/next.js_cve-2025-29927(未验证)(有源码)](https://github.com/0xPThree/next.js_cve-2025-29927) · [Exploit-Index 0xPb1/Next.js-CVE-2025-29927(未验证)](https://github.com/0xPb1/Next.js-CVE-2025-29927)
参考: [官方补丁](https://github.com/vercel/next.js/commit/52a078da3884efe6501613c7834a3d02a91676d2) · [官方补丁](https://github.com/vercel/next.js/commit/5fd3ae8f8542677c6294f32d18022731eab6fe48) · [参考](https://github.com/vercel/next.js/releases/tag/v12.3.5)

### F5 BIG-IP Incorrect Use of Privileged APIs Vulnerability
[CVE-2026-41225](https://nvd.nist.gov/vuln/detail/CVE-2026-41225) | P0 立即处置 | 边界设备/VPN | CVSS 9.1 | EPSS 0.4% | 披露 2026-05-13 | 入库 2026-12-16
🔥 KEV 在野利用,限期 2026-12-19
复现: 值得
影响: f5 big-ip_access_policy_manager >=17.1.0 <=17.1.3; f5 big-ip_access_policy_manager >=17.5.0 <=17.5.1
参考: [厂商通告](https://my.f5.com/manage/s/article/K000160916) · [参考](https://csirt.regione.toscana.it/impiego-di-agenti-di-ia-in-campagne-di-compromissione-automatizzate-bl01-261123-csirt-ita/) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-41225)

### Claris FileMaker Server Authorization Bypass Through User-Controlled Key Vulnerability
[CVE-2026-86934](https://nvd.nist.gov/vuln/detail/CVE-2026-86934) | P0 立即处置 | 开发库/依赖 | CVSS 9.1 | EPSS 0.3% | 披露 2026-09-23 | 入库 2026-12-16
🔥 KEV 在野利用,限期 2026-12-19
复现: 值得
影响: claris filemaker_server <26.0.3
参考: [厂商通告](https://support.claris.com/s/answerview?anum=000049217&language=en_US) · [参考](https://csirt.regione.toscana.it/impiego-di-agenti-di-ia-in-campagne-di-compromissione-automatizzate-bl01-261123-csirt-ita/) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-86934)

### Vite开发服务器文件读取与RCE
[CVE-2026-140097](https://nvd.nist.gov/vuln/detail/CVE-2026-140097) | P0 立即处置 | Web框架 | CVSS 9.1 | EPSS 2.3% | 披露 2026-11-30 | 入库 2026-12-12
🔥 KEV 在野利用,限期 2026-12-14 | PoC 源码可用
未授权攻击者向Vite开发服务器注入恶意导入，可读本地文件并执行代码。
复现: 值得 — 访问开发服务器导入/Worker入口，构造外部文件导入 · 影响面: 前端开发服务器，常暴露内网
处置: 升级Vite并避免将开发服务器暴露公网
PoC: [Exploit-Index vitejs/vite(未验证)(有源码)](https://github.com/vitejs/vite)
参考: [参考](https://github.com/vitejs/vite/blob/v6.4.6/packages/vite/CHANGELOG.md) · [参考](https://github.com/vitejs/vite/blob/v7.3.8/packages/vite/CHANGELOG.md) · [参考](https://github.com/vitejs/vite/blob/v8.1.7/packages/vite/CHANGELOG.md)

### TeamCity代理注册绕过可接管代理
[CVE-2026-136858](https://nvd.nist.gov/vuln/detail/CVE-2026-136858) | P0 立即处置 | 开发运维/CI | CVSS 9.1 | EPSS 1.7% | 披露 2026-12-02 | 入库 2026-12-11
🔥 KEV 在野利用,限期 2026-12-13 | PoC 源码可用
未认证攻击者可利用代理注册认证绕过，接管授权构建代理并控制CI构建流程。
复现: 值得 — 未授权向代理注册接口提交构造请求，绕过认证接管代理 · 影响面: CI服务器，内网高价值跳板
处置: 升级到2026.1.7/2026.2.3/2026.3
影响: jetbrains teamcity <2026.1.7; jetbrains teamcity >=2026.2 <2026.2.3
PoC: [foxcornlab/teamcity-scanner 0★(有源码)](https://github.com/foxcornlab/teamcity-scanner)
参考: [厂商通告](https://www.jetbrains.com/privacy-security/issues-fixed/) · [参考](https://watchtowr.com/intelligence/jetbrains-teamcity-authentication-bypass-cve-2026-136858/) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-136858)

### Adobe Commerce and Magento Incorrect Authorization Vulnerability 
[CVE-2026-71362](https://nvd.nist.gov/vuln/detail/CVE-2026-71362) | P0 立即处置 | CMS | CVSS 9.1 | EPSS 87.5% | 披露 2026-08-11 | 入库 2026-10-01
🔥 KEV 在野利用,限期 2026-09-27 | PoC 源码可用 | 开源,可源码审计复现
复现: 值得
影响: adobe commerce <2.4.4; adobe commerce_b2b <1.3.3
PoC: [dinosn/cve-2026-71362-magento-lab 5★(有源码)](https://github.com/dinosn/cve-2026-71362-magento-lab)
参考: [厂商通告](https://helpx.adobe.com/security/products/magento/apsb26-92.html)

### Mitel MiCollab OS Command Injection Vulnerability
[CVE-2026-146888](https://nvd.nist.gov/vuln/detail/CVE-2026-146888) | P0 立即处置 | CVSS 9.0 | 披露 2026-12-18 | 入库 2026-12-18
🔥 KEV 在野利用,限期 2026-12-21
复现: 值得
参考: [参考](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015)

### Acronis Backup OS Command Injection Vulnerability
[CVE-2026-152079](https://nvd.nist.gov/vuln/detail/CVE-2026-152079) | P0 立即处置 | CVSS 8.8 | EPSS 0.8% | 披露 2026-12-17 | 入库 2026-12-18
🔥 KEV 在野利用,限期 2027-01-01
复现: 值得
参考: [参考](https://security-advisory.acronis.com/advisories/SEC-12778) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-152079)

### Acronis Backup Improper Authorization Vulnerability
[CVE-2026-152070](https://nvd.nist.gov/vuln/detail/CVE-2026-152070) | P0 立即处置 | CVSS 8.8 | EPSS 0.1% | 披露 2026-12-17 | 入库 2026-12-18
🔥 KEV 在野利用,限期 2027-01-01
复现: 值得
参考: [参考](https://security-advisory.acronis.com/advisories/SEC-12765) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-152070)

### Mitel MiCollab OS Command Injection Vulnerability
[CVE-2026-155112](https://nvd.nist.gov/vuln/detail/CVE-2026-155112) | P0 立即处置 | CVSS 8.8 | 披露 2026-12-18 | 入库 2026-12-18
🔥 KEV 在野利用,限期 2026-12-21
复现: 值得
参考: [参考](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015)

### Chrome XML UAF致沙箱内代码执行
[CVE-2026-125350](https://nvd.nist.gov/vuln/detail/CVE-2026-125350) | P0 立即处置 | CVSS 8.8 | 披露 2026-11-10 | 入库 2026-11-11
🔥 KEV 在野利用,限期 2026-11-24 | PoC 源码可用 | 开源,可源码审计复现
远程攻击者诱导用户打开特制HTML页面，触发XML释放后重用，在沙箱内执行任意代码。
复现: 值得 — 特制HTML页面触发XML对象UAF，需渲染进程环境验证 · 影响面: 桌面浏览器，用户量大且常联网
处置: 升级Chrome至157.0.8103.50或更高版本
影响: google chrome <157.0.8103.50
PoC: [ashrafzaryouh/CVE-2026-125350 1★(仅README)](https://github.com/ashrafzaryouh/CVE-2026-125350) · [Frostmoon39206/CVE-2026-125350-PoC 0★(有源码)](https://github.com/Frostmoon39206/CVE-2026-125350-PoC)
参考: [厂商通告](https://chromereleases.googleblog.com/2026/11/stable-channel-update-for-desktop_018223192.html) · [参考](https://issues.chromium.org/issues/582442907) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-125350)

### 微软Windows Shell命令注入漏洞
[CVE-2026-96951](https://nvd.nist.gov/vuln/detail/CVE-2026-96951) | P0 立即处置 | 操作系统 | CVSS 8.8 | 披露 2026-10-13 | 入库 2026-10-13
🔥 KEV 在野利用,限期 2026-10-16
未授权攻击者可经网络向Windows Shell注入命令,绕过安全机制,风险面广。
复现: 值得 — 通过网络触发Windows Shell命令解析入口,注入特殊字符绕过安全机制 · 影响面: Windows终端与服务器,面广
处置: 尽快安装微软官方安全更新,核查受影响版本
影响: Microsoft(产品与版本待 NVD/厂商补充)
参考: [参考](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-96951)

### Apple Multiple Products Out-of-Bounds Write Vulnerability
[CVE-2026-86950](https://nvd.nist.gov/vuln/detail/CVE-2026-86950) | P0 立即处置 | 操作系统 | CVSS 8.8 | EPSS 1.2% | 披露 2026-09-28 | 入库 2026-10-01
🔥 KEV 在野利用,限期 2026-10-02 | PoC 源码可用
复现: 值得
影响: apple ipados <26.7.1; apple iphone_os <26.7.1
PoC: [msuiche/hotcell 5★(有源码)](https://github.com/msuiche/hotcell) · [DeAurity/CVE-2026-86950-POC 2★(仅README)](https://github.com/DeAurity/CVE-2026-86950-POC)
参考: [厂商通告](https://support.apple.com/en-us/149226) · [厂商通告](https://support.apple.com/en-us/149228) · [厂商通告](https://support.apple.com/en-us/149229)

### Microsoft SharePoint Code Injection Vulnerability
[CVE-2026-65660](https://nvd.nist.gov/vuln/detail/CVE-2026-65660) | P0 立即处置 | CVSS 8.8 | EPSS 2.1% | 披露 2026-08-11 | 入库 2026-10-01
🔥 KEV 在野利用,限期 2026-09-28 | 有PoC
复现: 值得
影响: microsoft sharepoint_server <16.0.19725.20522
PoC: [ShadowForge-Cyber/CVE-2026-65660-Poc 1★(仅README)](https://github.com/ShadowForge-Cyber/CVE-2026-65660-Poc) · [HORKimhab/CVE-2026-65660 0★(仅README)](https://github.com/HORKimhab/CVE-2026-65660)
参考: [厂商通告](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-65660)

### Six Apart Movable Type Observable Discrepancy Vulnerability
[CVE-2026-144980](https://nvd.nist.gov/vuln/detail/CVE-2026-144980) | P0 立即处置 | ERP/业务系统 | CVSS 8.7 | EPSS 0.8% | 披露 2026-12-23 | 入库 2026-12-23
🔥 KEV 在野利用,限期 2026-12-26
复现: 值得
影响: sixapart movable_type <2.21; sixapart movable_type <2.21
参考: [参考](https://jvn.jp/en/jp/JVN87281170/) · [厂商通告](https://movabletype.org/news/2026/12/mt-933-released.html) · [厂商通告](https://www.sixapart.jp/movabletype/news/2026/12/22-1100.html)

### Mitel MiCollab Initialization of a Resource with an Insecure Default Vulnerability
[CVE-2026-155111](https://nvd.nist.gov/vuln/detail/CVE-2026-155111) | P0 立即处置 | CVSS 8.1 | 披露 2026-12-18 | 入库 2026-12-18
🔥 KEV 在野利用,限期 2026-12-21
复现: 值得
参考: [参考](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-155111)

### Microsoft IIS路径等价RCE
[CVE-2026-105519](https://nvd.nist.gov/vuln/detail/CVE-2026-105519) | P0 立即处置 | 操作系统 | CVSS 8.1 | 披露 2026-12-10 | 入库 2026-12-11
🔥 KEV 在野利用,限期 2026-12-13 | PoC 源码可用
未授权攻击者可经网络利用路径等价缺陷在IIS服务器执行代码，导致系统被接管
复现: 值得 — 未授权网络请求构造路径等价绕过；入口为IIS Web服务 · 影响面: 公网IIS服务器，Web入口
处置: 升级微软修复版本；限制IIS暴露并排查入侵痕迹
影响: Microsoft(产品与版本待 NVD/厂商补充)
PoC: [BLuef0x27/IIS2Bleed-Nemesiis-detection-kit 23★(仅README)](https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit) · [mr-r3b00t/CVE-2026-142748-CVE-2026-105519-IIS-audit 10★(有源码)](https://github.com/mr-r3b00t/CVE-2026-142748-CVE-2026-105519-IIS-audit)
参考: [参考](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-105519)

### WordPress核心升级期远程代码执行
[CVE-2026-119977](https://nvd.nist.gov/vuln/detail/CVE-2026-119977) | P0 立即处置 | CMS | CVSS 8.1 | EPSS 0.6% | 披露 2026-10-31 | 入库 2026-11-04
🔥 KEV 在野利用,限期 2026-11-06
未认证攻击者可在核心升级窗口访问可预测暂存路径并执行代码
复现: 值得 — 升级窗口期访问可预测暂存路径，构造包触发执行 · 影响面: WordPress站点核心，暴露Web可打
处置: 立即升级至修复版本；升级窗口限制访问并清理暂存
影响: WordPress(产品与版本待 NVD/厂商补充)
参考: [参考](https://core.trac.wordpress.org/browser/tags/7.1.3/src/wp-admin/includes/class-core-upgrader.php#L162) · [参考](https://core.trac.wordpress.org/browser/tags/7.1.3/src/wp-admin/includes/class-wp-upgrader.php#L378) · [参考](https://core.trac.wordpress.org/browser/tags/7.1.3/src/wp-admin/includes/update-core.php#L1549)

### PHP全局状态UAF可致远程代码执行
[CVE-2026-109619](https://nvd.nist.gov/vuln/detail/CVE-2026-109619) | P0 立即处置 | 安全设备 | CVSS 8.1 | EPSS 100.0% | 披露 2026-10-21 | 入库 2026-10-22
🔥 KEV 在野利用,限期 2026-10-29 | PoC 源码可用 | 开源,可源码审计复现
远程攻击者通过构造请求输入，使临时指向请求内存的全局状态被提前释放，已在野利用，可导致内存破坏乃至代码执行
复现: 值得 — 无；需构造请求使全局状态残留指向已释放请求内存，依赖特定扩展组合 · 影响面: Web运行环境核心组件，影响面极广
处置: 升级到 8.2.35 或 8.3.36 及以上版本，并排查历史请求日志中的异常利用痕迹
影响: php php >=5.4.0 <8.2.35; php php >=8.3.0 <8.3.36
PoC: [ikow/php2shell-poc 1834★(仅README)](https://github.com/ikow/php2shell-poc) · [eness/php2shell-CVE-2026-109618-CVE-2026-109619-PoC 1019★(有源码)](https://github.com/eness/php2shell-CVE-2026-109618-CVE-2026-109619-PoC)
参考: [厂商通告](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp) · [参考](http://www.openwall.com/lists/oss-security/2026/10/21/16) · [参考](http://www.openwall.com/lists/oss-security/2026/10/21/17)

### Citrix NetScaler Improper Restriction of Operations within the Bounds of a Memory Buffer Vulnerability
[CVE-2026-88772](https://nvd.nist.gov/vuln/detail/CVE-2026-88772) | P0 立即处置 | 边界设备/VPN | CVSS 8.1 | EPSS 1.3% | 披露 2026-09-27 | 入库 2026-09-30
🔥 KEV 在野利用,限期 2026-09-30 | PoC 源码可用
复现: 值得
影响: citrix netscaler_application_delivery_controller >=13.1 <13.1-64.23; citrix netscaler_application_delivery_controller >=13.1 <13.1.37.279
PoC: [murrez/CVE-2026-88772 13★(有源码)](https://github.com/murrez/CVE-2026-88772) · [ThomasPoppelgaard/netscaler-ctx697096-checker 12★(有源码)](https://github.com/ThomasPoppelgaard/netscaler-ctx697096-checker)
参考: [厂商通告](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697096&articleTitle=Citrix_NetScaler_ADC_and_Citrix_NetScaler_Gateway_Security_Bulletin_for_CVE_2026_88771_CVE_2026_88772_CVE_2026_88773_CVE_2026_88774_CVE_2026_88775_CVE_2026_88776_CVE_2026_88777_and_CVE_2026_88778)

### WordPress Core Remote File Inclusion Vulnerability
[CVE-2026-87902](https://nvd.nist.gov/vuln/detail/CVE-2026-87902) | P0 立即处置 | CMS | CVSS 8.1 | EPSS 19.8% | 披露 2026-09-22 | 入库 2026-09-30
🔥 KEV 在野利用,限期 2026-09-28 | PoC 源码可用 | 开源,可源码审计复现
复现: 值得
影响: wordpress wordpress <4.7.37; wordpress wordpress >=4.8 <4.8.32
PoC: [ressl/cve-2026-87902-poc 38★(有源码)](https://github.com/ressl/cve-2026-87902-poc) · [abraxas/CVE-2026-87902 33★(有源码)](https://github.com/abraxas/CVE-2026-87902)
参考: [厂商通告](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-7hp8-65ch-5whp)

### Mitel MiCollab Untrusted Search Path Vulnerability
[CVE-2026-155117](https://nvd.nist.gov/vuln/detail/CVE-2026-155117) | P0 立即处置 | CVSS 7.8 | 披露 2026-12-18 | 入库 2026-12-18
🔥 KEV 在野利用,限期 2026-12-21
复现: 值得
参考: [参考](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-155117)

### Apple Multiple Products Out-of-Bounds Write Vulnerability
[CVE-2022-26771](https://nvd.nist.gov/vuln/detail/CVE-2022-26771) | P0 立即处置 | 操作系统 | CVSS 7.8 | EPSS 2.3% | 披露 2022-05-26 | 入库 2026-12-16
🔥 KEV 在野利用,限期 2026-12-19
复现: 值得
影响: apple ipados <15.5; apple iphone_os <15.5
参考: [厂商通告](https://support.apple.com/en-us/HT213253) · [厂商通告](https://support.apple.com/en-us/HT213254) · [厂商通告](https://support.apple.com/en-us/HT213258)

### Quantum CatDV Server Improper Neutralization of Special Elements used in an SQL Command Vulnerability
[CVE-2026-156442](https://nvd.nist.gov/vuln/detail/CVE-2026-156442) | P0 立即处置 | CVSS 7.7 | EPSS 0.5% | 披露 2026-12-21 | 入库 2026-12-23
🔥 KEV 在野利用,限期 2026-12-26 | PoC 源码可用
复现: 值得
PoC: [foxcornlab/catdv-scanner 0★(有源码)](https://github.com/foxcornlab/catdv-scanner)
参考: [参考](https://www.quantum.com/en/service-support/downloads-and-firmware/catdv/) · [参考](https://www.quantum.com/en/service-support/security-bulletins/) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-156442)

### Argo Project Argo CD Improper Authentication Vulnerability
[CVE-2024-37152](https://nvd.nist.gov/vuln/detail/CVE-2024-37152) | P0 立即处置 | 容器/虚拟化 | CVSS 7.5 | EPSS 2.3% | 披露 2024-06-06 | 入库 2026-12-17
🔥 KEV 在野利用,限期 2026-12-19 | PoC 源码可用 | 开源,可源码审计复现
复现: 值得
影响: argoproj argo_cd >=2.9.3 <2.9.17; argoproj argo_cd >=2.10.0 <2.10.12
PoC: [Exploit-Index 20142995/nuclei-templates(未验证)](https://github.com/20142995/nuclei-templates) · [Exploit-Index argoproj/argo-cd(未验证)(有源码)](https://github.com/argoproj/argo-cd)
参考: [官方补丁](https://github.com/argoproj/argo-cd/commit/256d90178b11b04bc8174d08d7b663a2a7b1771b) · [厂商通告](https://github.com/argoproj/argo-cd/security/advisories/GHSA-87p9-x75h-p4j2) · [参考](https://www.acn.gov.it/portale/w/impiego-di-agenti-di-ia-in-campagne-di-compromissione-automatizzate)

### Apple Multiple Products Out-of-Bounds Write Vulnerability
[CVE-2022-32793](https://nvd.nist.gov/vuln/detail/CVE-2022-32793) | P0 立即处置 | 操作系统 | CVSS 7.5 | EPSS 1.2% | 披露 2022-08-24 | 入库 2026-12-17
🔥 KEV 在野利用,限期 2026-12-19 | 有PoC
复现: 值得
影响: apple ipados <15.6; apple iphone_os <15.6
PoC: [Exploit-Index pawan-shivarkar/List-of-CVE-s-(未验证)(仅README)](https://github.com/pawan-shivarkar/List-of-CVE-s-) · [Exploit-Index pawan-shivarkar/pawan-shivarkar(未验证)(仅README)](https://github.com/pawan-shivarkar/pawan-shivarkar)
参考: [参考](https://lists.fedoraproject.org/archives/list/package-announce%40lists.fedoraproject.org/message/7SETAAXEPGNBMYKTUDFEZHS5LGSQ64QL/) · [参考](https://lists.fedoraproject.org/archives/list/package-announce%40lists.fedoraproject.org/message/YKJGV2EXVMYQW3OAJNI4WUTKKVMD2YYK/) · [厂商通告](https://support.apple.com/en-us/HT213340)

### Microsoft Windows Out-of-bounds Read Vulnerability
[CVE-2026-145705](https://nvd.nist.gov/vuln/detail/CVE-2026-145705) | P0 立即处置 | 操作系统 | CVSS 7.5 | EPSS 76.9% | 披露 2026-12-08 | 入库 2026-12-17
🔥 KEV 在野利用,限期 2026-12-19 | PoC 源码可用
复现: 值得
影响: Microsoft(产品与版本待 NVD/厂商补充)
PoC: [Exploit-Index Ghost-Bx1/aspnet-exploits(未验证)(仅README)](https://github.com/Ghost-Bx1/aspnet-exploits) · [Exploit-Index Hann1bl3L3ct3r/IIS2Bleed(未验证)(有源码)](https://github.com/Hann1bl3L3ct3r/IIS2Bleed) · [Exploit-Index Ibonok/CVE-2026-145705-Poc(未验证)](https://github.com/Ibonok/CVE-2026-145705-Poc)
参考: [参考](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705) · [参考](https://cert-portal.siemens.com/productcert/html/ssa-476645.html) · [参考](https://cert-portal.siemens.com/productcert/html/ssa-774070.html)

### Bitbucket DC 未授权任意文件读取
[CVE-2026-21589](https://nvd.nist.gov/vuln/detail/CVE-2026-21589) | P0 立即处置 | OA/协同办公 | CVSS 7.5 | EPSS 2.8% | 披露 2026-10-05 | 入库 2026-10-08
🔥 KEV 在野利用,限期 2026-10-18 | PoC 源码可用
未认证攻击者可直接读取应用根目录下特定文件，需预知文件名与路径，导致源码、配置等敏感信息泄露。
复现: 值得 — 未授权请求访问应用根目录文件的接口，需预知精确文件名与路径 · 影响面: 企业代码托管平台，内网高价值目标
处置: 升级到 9.4.26 或 10.2.8 及以上版本
影响: atlassian bitbucket_data_center >=7.17.0 <9.4.26; atlassian bitbucket_data_center >=9.5.0 <10.2.8
PoC: [watchtowrlabs/watchTowr-vs-Atlassian-CVE-2026-21589 14★(有源码)](https://github.com/watchtowrlabs/watchTowr-vs-Atlassian-CVE-2026-21589) · [MarcusProgram/CVE-2026-21589 10★(有源码)](https://github.com/MarcusProgram/CVE-2026-21589)
参考: [厂商通告](https://jira.atlassian.com/browse/BAM-26567) · [厂商通告](https://jira.atlassian.com/browse/BSERV-20604) · [厂商通告](https://jira.atlassian.com/browse/CONFSERVER-104488)

### Citrix NetScaler Improper Restriction of Operations within the Bounds of a Memory Buffer Vulnerability
[CVE-2026-88779](https://nvd.nist.gov/vuln/detail/CVE-2026-88779) | P0 立即处置 | 边界设备/VPN | CVSS 7.5 | EPSS 0.5% | 披露 2026-10-04 | 入库 2026-10-05
🔥 KEV 在野利用,限期 2026-10-07 | PoC 源码可用
复现: 值得
影响: citrix netscaler_application_delivery_controller >=13.1 <13.1-37.282; citrix netscaler_application_delivery_controller >=13.1 <13.1-37.282
PoC: [ThomasPoppelgaard/netscaler-ctx697096-checker 15★(有源码)](https://github.com/ThomasPoppelgaard/netscaler-ctx697096-checker) · [orjanj/netscaler_threat_hunt_helper 0★(有源码)](https://github.com/orjanj/netscaler_threat_hunt_helper)
参考: [厂商通告](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697174) · [厂商通告](https://community.citrix.com/techzone-blogs/110_security-updates/understanding-and-addressing-cve-2026-88779-in-citrix-netscaler-adc-and-citrix-netscaler-gateway/)

### AhsayCBS random参数认证绕过
[CVE-2026-105133](https://nvd.nist.gov/vuln/detail/CVE-2026-105133) | P0 立即处置 | CVSS 7.3 | EPSS 0.4% | 披露 2026-10-04 | 入库 2026-10-14
🔥 KEV 在野利用,限期 2026-10-17 | PoC 源码可用
攻击者操纵random参数即可绕过认证获取AhsayCBS管理权限,该漏洞已在野利用。
复现: 值得 — 认证接口传入random参数,构造特定取值绕过校验 · 影响面: 备份服务器,管理面常暴露公网
处置: 升级至10.3.2之后版本,限制管理端口公网暴露并排查入侵痕迹
PoC: [horizon3ai/AhsayCBS-Auth-Bypass-RCE 1★(有源码)](https://github.com/horizon3ai/AhsayCBS-Auth-Bypass-RCE)
参考: [参考](https://vuldb.com/cve/CVE-2026-105133) · [参考](https://vuldb.com/submit/942688) · [参考](https://vuldb.com/vuln/413350)

### Mitel MiCollab OS Command Injection Vulnerability
[CVE-2026-146859](https://nvd.nist.gov/vuln/detail/CVE-2026-146859) | P0 立即处置 | CVSS 7.2 | 披露 2026-12-18 | 入库 2026-12-18
🔥 KEV 在野利用,限期 2026-12-21
复现: 值得
参考: [参考](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-146859)

### Mitel MiCollab SQL Injection Vulnerability
[CVE-2026-146857](https://nvd.nist.gov/vuln/detail/CVE-2026-146857) | P0 立即处置 | CVSS 7.2 | 披露 2026-12-18 | 入库 2026-12-18
🔥 KEV 在野利用,限期 2026-12-21
复现: 值得
参考: [参考](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-146857)

### Apple iOS and iPadOS SQL Injection Vulnerability
[CVE-2026-145459](https://nvd.nist.gov/vuln/detail/CVE-2026-145459) | P0 立即处置 | 操作系统 | CVSS 7.0 | EPSS 0.4% | 披露 2026-12-21 | 入库 2026-12-23
🔥 KEV 在野利用,限期 2026-12-25
复现: 值得
影响: apple ipados <27.3.1; apple iphone_os <27.3.1
参考: [厂商通告](https://support.apple.com/en-us/150281) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-145459)

### Ivanti VPN提权至root
[CVE-2026-111357](https://nvd.nist.gov/vuln/detail/CVE-2026-111357) | P0 立即处置 | 边界设备/VPN | CVSS 7.0 | EPSS 0.3% | 披露 2026-10-15 | 入库 2026-10-30
🔥 KEV 在野利用,限期 2026-11-02
攻击者可滥用DSCache信任缺陷提权至root，已在野利用并控制VPN设备
复现: 值得 — 滥用DSCache配置信任缺陷触发提权至root · 影响面: 边界VPN设备，常暴露公网
处置: 升级至25.1.1.3并排查DSCache配置
影响: ivanti connect_secure >=25.1.0.0 <25.1.1.3
参考: [厂商通告](https://hub.ivanti.com/s/article/Security-Advisory-Ivanti-Connect-Secure-CVE-2026-104935) · [参考](https://www.volexity.com/blog/2026/10/13/a-series-of-unauthenticated-events-chained-exploitation-of-ivanti-connect-secure-zero-days/) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-111357)

### Mitel MiCollab Use of Hard-coded Credentials Vulnerability
[CVE-2026-146879](https://nvd.nist.gov/vuln/detail/CVE-2026-146879) | P0 立即处置 | CVSS 6.5 | 披露 2026-12-18 | 入库 2026-12-18
🔥 KEV 在野利用,限期 2026-12-21
复现: 值得
参考: [参考](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-146879)

### Adobe Experience Manager Server-Side Request Forgery Vulnerability
[CVE-2025-54249](https://nvd.nist.gov/vuln/detail/CVE-2025-54249) | P0 立即处置 | CVSS 6.5 | EPSS 24.6% | 披露 2025-09-09 | 入库 2026-12-17
🔥 KEV 在野利用,限期 2026-12-30 | PoC 源码可用
复现: 值得
影响: adobe experience_manager <=6.5.23.0; adobe experience_manager <=2025.8.0
PoC: [Exploit-Index ARPSyndicate/cve-scores(可信✓)(仅README)](https://github.com/ARPSyndicate/cve-scores) · [Exploit-Index assetnote/hopgoblin(未验证)(有源码)](https://github.com/assetnote/hopgoblin)
参考: [厂商通告](https://helpx.adobe.com/security/products/experience-manager/apsb25-90.html) · [参考](https://csirt.regione.toscana.it/impiego-di-agenti-di-ia-in-campagne-di-compromissione-automatizzate-bl01-261123-csirt-ita/) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2025-54249)

### SAP NetWeaver门户JNDI注入
[CVE-2025-42884](https://nvd.nist.gov/vuln/detail/CVE-2025-42884) | P0 立即处置 | OA/协同办公 | CVSS 6.5 | EPSS 0.3% | 披露 2025-11-11 | 入库 2026-11-21
🔥 KEV 在野利用,限期 2026-11-23
未认证攻击者可向门户JNDI查找注入环境属性或URL，访问非预期提供者并泄露或篡改服务器信息。
复现: 值得 — 未认证访问门户JNDI查找入口，注入环境属性/URL，需可访问提供者 · 影响面: 企业门户/OA，常暴露内网或公网
处置: 升级SAP修复版本；限制JNDI提供者并校验查找URL
影响: sap netweaver_enterprise_portal
参考: [参考](https://me.sap.com/notes/3660969) · [厂商通告](https://url.sap/sapsecuritypatchday) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2025-42884)

### FortiOS 路径遍历任意文件读取
[CVE-2025-61624](https://nvd.nist.gov/vuln/detail/CVE-2025-61624) | P0 立即处置 | 边界设备/VPN | CVSS 6.5 | EPSS 0.6% | 披露 2026-04-14 | 入库 2026-10-16
🔥 KEV 在野利用,限期 2026-10-19
攻击者可构造路径遍历读取设备受限目录外文件，影响6.4至7.6.4全线版本，已在野利用。
复现: 值得 — 构造含 ../ 的路径参数遍历读取设备受限目录外文件 · 影响面: 边界防火墙/VPN设备，常暴露公网
处置: 升级至 FortiOS 7.6.5 或 7.4.10 及以上版本，并排查入侵痕迹
影响: fortinet fortios >=6.4.0 <7.4.10; fortinet fortios >=7.6.0 <7.6.5
参考: [厂商通告](https://fortiguard.fortinet.com/psirt/FG-IR-26-122) · [参考](https://cert-portal.siemens.com/productcert/html/ssa-975644.html) · [参考](https://unit42.paloaltonetworks.com/fortimanager-cve-2024-47575-peerstitch-malware/#post-188095-_guyq53ar8k05)

### Liferay Portal and DXP Cross-Site Scripting Vulnerability
[CVE-2025-4388](https://nvd.nist.gov/vuln/detail/CVE-2025-4388) | P0 立即处置 | CMS | CVSS 6.1 | EPSS 3.9% | 披露 2025-05-06 | 入库 2026-12-17
🔥 KEV 在野利用,限期 2026-12-19 | PoC 源码可用
复现: 值得
影响: liferay digital_experience_platform >=2024.Q1.1 <2024.Q1.13; liferay digital_experience_platform >=2024.q2.0 <2024.q4.6
PoC: [Exploit-Index ARPSyndicate/cve-scores(可信✓)(仅README)](https://github.com/ARPSyndicate/cve-scores) · [Exploit-Index hsamnguyen/lastest-update-bounty(未验证)(有源码)](https://github.com/hsamnguyen/lastest-update-bounty) · [Exploit-Index rix4uni/medium-writeups(未验证)](https://github.com/rix4uni/medium-writeups)
参考: [厂商通告](https://liferay.dev/portal/security/known-vulnerabilities/-/asset_publisher/jekt/content/CVE-2025-4388) · [参考](https://csirt.regione.toscana.it/impiego-di-agenti-di-ia-in-campagne-di-compromissione-automatizzate-bl01-261123-csirt-ita/) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2025-4388)

### Liferay Portal and DXP Open Redirect Vulnerability
[CVE-2024-25608](https://nvd.nist.gov/vuln/detail/CVE-2024-25608) | P0 立即处置 | CMS | CVSS 6.1 | EPSS 1.0% | 披露 2024-02-20 | 入库 2026-12-17
🔥 KEV 在野利用,限期 2026-12-30
复现: 值得
影响: liferay digital_experience_platform <7.2; liferay liferay_portal <7.4.3.19
参考: [厂商通告](https://liferay.dev/portal/security/known-vulnerabilities/-/asset_publisher/jekt/content/cve-2024-25608) · [参考](https://www.acn.gov.it/portale/en/w/impiego-di-agenti-di-ia-in-campagne-di-compromissione-automatizzate) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2024-25608)

### Liferay Portal and DXP Cross-Site Scripting Vulnerability
[CVE-2025-4576](https://nvd.nist.gov/vuln/detail/CVE-2025-4576) | P0 立即处置 | CMS | CVSS 6.1 | EPSS 0.6% | 披露 2025-08-08 | 入库 2026-12-17
🔥 KEV 在野利用,限期 2026-12-19 | 有PoC
复现: 值得
影响: liferay digital_experience_platform >=2024.q1.1 <=2024.q1.15; liferay digital_experience_platform >=2024.q2.0 <=2024.q2.13
PoC: [Exploit-Index fkie-cad/nvd-json-data-feeds(可信✓)(仅README)](https://github.com/fkie-cad/nvd-json-data-feeds)
参考: [厂商通告](https://liferay.dev/portal/security/known-vulnerabilities/-/asset_publisher/jekt/content/CVE-2025-4576) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2025-4576)

### Drupal Core Missing Authorization Vulnerability
[CVE-2026-154269](https://nvd.nist.gov/vuln/detail/CVE-2026-154269) | P0 立即处置 | CMS | CVSS 5.3 | 披露 2026-12-17 | 入库 2026-12-18
🔥 KEV 在野利用,限期 2026-12-20 | PoC 源码可用
复现: 值得
影响: Drupal(产品与版本待 NVD/厂商补充)
PoC: [dinosn/CVE-2026-154269 4★(有源码)](https://github.com/dinosn/CVE-2026-154269) · [tkocon95/CVE-2026-154269 0★(有源码)](https://github.com/tkocon95/CVE-2026-154269)
参考: [参考](https://www.drupal.org/sa-core-2026-020) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-154269)

### Apache Tomcat Improper Input Validation Vulnerability
[CVE-2023-45648](https://nvd.nist.gov/vuln/detail/CVE-2023-45648) | P0 立即处置 | Web中间件 | CVSS 5.3 | EPSS 5.9% | 披露 2023-10-10 | 入库 2026-12-17
🔥 KEV 在野利用,限期 2026-12-19 | PoC 源码可用 | 开源,可源码审计复现
复现: 值得
影响: apache tomcat >=8.5.0 <8.5.94; apache tomcat >=9.0.1 <9.0.81
PoC: [Exploit-Index ckiellandpanw/brokenbank(未验证)(有源码)](https://github.com/ckiellandpanw/brokenbank) · [Exploit-Index fkie-cad/nvd-json-data-feeds(可信✓)(仅README)](https://github.com/fkie-cad/nvd-json-data-feeds) · [Exploit-Index fractal-visi0n/security-assessement(未验证)](https://github.com/fractal-visi0n/security-assessement)
参考: [厂商通告](https://lists.apache.org/thread/2pv8yz1pyp088tsxfb7ogltk9msk0jdp) · [参考](http://www.openwall.com/lists/oss-security/2023/10/10/10) · [参考](https://lists.debian.org/debian-lts-announce/2023/10/msg00020.html)

### MiCollab AWV未认证认证绕过
[CVE-2026-133324](https://nvd.nist.gov/vuln/detail/CVE-2026-133324) | P0 立即处置 | CVSS 5.3 | EPSS 0.4% | 披露 2026-11-19 | 入库 2026-11-26
🔥 KEV 在野利用,限期 2026-11-28
未认证攻击者可利用认证处理缺陷绕过登录，在应用内执行未授权操作。
复现: 值得 — 未认证访问AWV认证入口，构造请求绕过认证 · 影响面: 统一通信/会议系统，常暴露公网
处置: 升级厂商修复版本，限制AWV公网访问并审计异常访问
影响: mitel micollab <=10.3.0.18
参考: [厂商通告](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0012) · [参考](https://accenture.github.io/cyber-intelligence/micollab-exploitation/) · [参考](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-133324)

### GeoServer XXE未授权读取本地文件
[CVE-2026-120705](https://nvd.nist.gov/vuln/detail/CVE-2026-120705) | P0 立即处置 | 入库 2026-11-27
🔥 KEV 在野利用,限期 2026-11-30 | PoC 源码可用
未认证攻击者向WFS 2.0 GetFeatureById的ID参数注入XML外部实体，读取本地文件或发起SSRF
复现: 值得 — 未授权请求WFS 2.0 GetFeatureById，在ID参数注入XML实体 · 影响面: GIS服务中间件，常直接暴露公网
处置: 升级GeoServer至官方修复版本，临时禁用WFS 2.0存储查询
PoC: [Crypto-Cat/geoserver-unauth-rce-poc 37★(有源码)](https://github.com/Crypto-Cat/geoserver-unauth-rce-poc)

### GeoServer服务级角色校验未授权绕过
[CVE-2026-129243](https://nvd.nist.gov/vuln/detail/CVE-2026-129243) | P0 立即处置 | 入库 2026-11-27
🔥 KEV 在野利用,限期 2026-11-30 | PoC 源码可用
未认证攻击者构造带服务前缀参数的请求，绕过服务级角色检查并调用受保护操作
复现: 值得 — 未授权发送带服务前缀参数的请求，验证角色校验被绕过 · 影响面: GIS服务中间件，常直接暴露公网
处置: 升级GeoServer至修复版本，并复核服务级角色配置
PoC: [Crypto-Cat/geoserver-unauth-rce-poc 37★(有源码)](https://github.com/Crypto-Cat/geoserver-unauth-rce-poc)

### D-Link摄像头命令注入RCE
[CVE-2026-163802](https://nvd.nist.gov/vuln/detail/CVE-2026-163802) | P1 重点关注 | 视频监控 | CVSS 10.0 | 披露 2027-01-01 | 入库 2027-01-02
远程攻击者可经 websKernalParameter 的 Currenttime 参数注入系统命令，控制设备
复现: 值得 — websKernalParameter 处理 Currenttime 参数触发注入 · 影响面: 老旧网络摄像头，常暴露公网
处置: 升级至修复固件，关闭公网管理并限制管理口访问
参考: [参考](https://github.com/ruanyi101/router-firmware-security-advisories/tree/main/d-link/dcs-932l/1.14.04/DCS932L-F1) · [参考](https://raw.githubusercontent.com/ruanyi101/router-firmware-security-advisories/main/d-link/dcs-932l/1.14.04/DCS932L-F1/poc-request.txt) · [参考](https://vuldb.com/cve/CVE-2026-163802)

### Mercury路由器命令行注入RCE
[CVE-2026-162121](https://nvd.nist.gov/vuln/detail/CVE-2026-162121) | P1 重点关注 | CVSS 10.0 | EPSS 2.8% | 披露 2026-12-30 | 入库 2026-12-31
远程攻击者可向/bin/ated注入系统命令执行任意指令并获取设备权限，厂商未回应且无修复。
复现: 值得 — 远程访问/bin/ated相关功能，传入特制参数触发命令注入 · 影响面: 家用/小型边界路由器
处置: 暂无官方修复，隔离设备、限制管理面公网暴露
参考: [参考](https://gist.github.com/aaaakkun/0b757621a24fb677d9b4652e213dad89) · [参考](https://vuldb.com/cve/CVE-2026-162121) · [参考](https://vuldb.com/submit/1140130)

### Mercury路由器命令注入RCE
[CVE-2026-162122](https://nvd.nist.gov/vuln/detail/CVE-2026-162122) | P1 重点关注 | CVSS 10.0 | EPSS 2.8% | 披露 2026-12-30 | 入库 2026-12-31
远程攻击者通过未明功能点向设备注入系统命令即可获得设备控制权，厂商未提供修复。
复现: 值得 — 远程访问设备管理相关接口，构造参数触发命令注入 · 影响面: 家用/小型边界路由器
处置: 暂无官方修复，停用或隔离设备并关闭外网管理
参考: [参考](https://github.com/Axelioc/CVE/blob/main/SUCHAI/suchai-fsw/obc_system/obc_system.md) · [参考](https://vuldb.com/cve/CVE-2026-162122) · [参考](https://vuldb.com/submit/1140712)

### Mercury路由器文件名参数命令注入
[CVE-2026-162124](https://nvd.nist.gov/vuln/detail/CVE-2026-162124) | P1 重点关注 | CVSS 10.0 | 披露 2026-12-30 | 入库 2026-12-31
远程攻击者控制file_name参数即可注入系统命令并执行任意代码，厂商未回应、无补丁。
复现: 值得 — 远程调用含file_name参数的功能，参数中拼接命令即可 · 影响面: 家用/小型边界路由器
处置: 暂无官方修复，隔离设备并限制管理面访问
参考: [参考](https://github.com/Axelioc/CVE/blob/main/SUCHAI/suchai-fsw/tm_merge_file/tm_merge_file.md) · [参考](https://vuldb.com/cve/CVE-2026-162124) · [参考](https://vuldb.com/submit/1140880)

### CVE-2026-159443
[CVE-2026-159443](https://nvd.nist.gov/vuln/detail/CVE-2026-159443) | P1 重点关注 | CVSS 10.0 | 披露 2026-12-24 | 入库 2026-12-25
复现: 值得
参考: [参考](https://cwasecurity.com/research/facilemanager-ghsa-5qxh-hgqp-268p/) · [参考](https://github.com/facileManager/facileManager/blob/v6.0.10-complete/server/fm-modules/facileManager/pages/admin-servers.php#L25-L63) · [参考](https://github.com/facileManager/facileManager/blob/v6.0.10-complete/server/fm-modules/fmDNS/classes/class_servers.php#L275-L311)

### CVE-2026-158537
[CVE-2026-158537](https://nvd.nist.gov/vuln/detail/CVE-2026-158537) | P1 重点关注 | Web中间件 | CVSS 10.0 | 披露 2026-12-23 | 入库 2026-12-23
复现: 值得
参考: [参考](https://github.com/dujiaode/Tenda/tree/main/fh1201/v1.2.0.19_946/FH1201-F18) · [参考](https://vuldb.com/cve/CVE-2026-158537) · [参考](https://vuldb.com/submit/1143948)

### CVE-2026-158912
[CVE-2026-158912](https://nvd.nist.gov/vuln/detail/CVE-2026-158912) | P1 重点关注 | CVSS 10.0 | 披露 2026-12-23 | 入库 2026-12-23
复现: 值得
参考: [参考](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0005)

### CVE-2026-158921
[CVE-2026-158921](https://nvd.nist.gov/vuln/detail/CVE-2026-158921) | P1 重点关注 | CVSS 10.0 | 披露 2026-12-23 | 入库 2026-12-23
复现: 值得
参考: [参考](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0005)

### CVE-2026-158923
[CVE-2026-158923](https://nvd.nist.gov/vuln/detail/CVE-2026-158923) | P1 重点关注 | CVSS 10.0 | 披露 2026-12-23 | 入库 2026-12-23
复现: 值得
参考: [参考](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0005)

### CVE-2026-93603
[CVE-2026-93603](https://nvd.nist.gov/vuln/detail/CVE-2026-93603) | P1 重点关注 | CVSS 10.0 | EPSS 0.5% | 披露 2026-12-22 | 入库 2026-12-23
PoC 源码可用 | 开源,可源码审计复现
复现: 值得
影响: npm:vm2 <= 3.12.0(修复: 3.12.1)
PoC: [Exploit-Index patriksimek/vm2(未验证)(有源码)](https://github.com/patriksimek/vm2)

### CVE-2026-102738
[CVE-2026-102738](https://nvd.nist.gov/vuln/detail/CVE-2026-102738) | P1 重点关注 | CVSS 10.0 | 披露 2026-12-22 | 入库 2026-12-23
复现: 值得
参考: [参考](https://github.com/ZoeyVid/NPMplus/commit/a52d1eb278f34fc37dee89c3d17eac929b45ffde) · [参考](https://github.com/ZoeyVid/NPMplus/releases/tag/2026-07-23-r1) · [参考](https://github.com/ZoeyVid/NPMplus/security/advisories/GHSA-wj85-328x-ww6r)

### CVE-2026-156354
[CVE-2026-156354](https://nvd.nist.gov/vuln/detail/CVE-2026-156354) | P1 重点关注 | 视频监控 | CVSS 10.0 | EPSS 4.2% | 披露 2026-12-22 | 入库 2026-12-23
复现: 值得
参考: [参考](https://github.com/Zimo-666/cves/tree/main/d-link-dcs-933l/01-landap-change-idpassword-command-injection) · [参考](https://vuldb.com/cve/CVE-2026-156354) · [参考](https://vuldb.com/submit/1143707)

### CVE-2026-156603
[CVE-2026-156603](https://nvd.nist.gov/vuln/detail/CVE-2026-156603) | P1 重点关注 | CVSS 10.0 | EPSS 3.1% | 披露 2026-12-22 | 入库 2026-12-23
复现: 值得
参考: [参考](https://hackmd.io/QLNWEETwQWun-jwpAey-4A) · [参考](https://vuldb.com/cve/CVE-2026-156603) · [参考](https://vuldb.com/submit/1143185)

### CVE-2026-93606
[CVE-2026-93606](https://nvd.nist.gov/vuln/detail/CVE-2026-93606) | P1 重点关注 | CVSS 10.0 | EPSS 0.5% | 披露 2026-12-22 | 入库 2026-12-23
开源,可源码审计复现
复现: 值得
影响: npm:vm2 <= 3.12.0(修复: 3.12.1)

### CVE-2026-156901
[CVE-2026-156901](https://nvd.nist.gov/vuln/detail/CVE-2026-156901) | P1 重点关注 | CVSS 10.0 | 披露 2026-12-22 | 入库 2026-12-23
复现: 值得
参考: [参考](https://github.com/gl-inet/CVE-issues/blob/main/4.0.0/AstroWarp(SDWAN)%20API%20Command%20Injection%20via%20thevirtual_ip_info%20Field%20Allows%20Arbitrary%20Command%20Execution%20as%20Root.md) · [参考](https://vuldb.com/cve/CVE-2026-156901) · [参考](https://vuldb.com/submit/1112997)

### CVE-2026-132058
[CVE-2026-132058](https://nvd.nist.gov/vuln/detail/CVE-2026-132058) | P1 重点关注 | CVSS 10.0 | 披露 2026-12-18 | 入库 2026-12-18
复现: 值得
参考: [参考](https://cert.pl/posts/2026/12/CVE-2026-132058) · [参考](https://perfexcrm.com/) · [参考](https://perfexcrm.com/docs/classic/3.x/changelog/version-3-4-1-security-maintenance-release)

### CVE-2026-155120
[CVE-2026-155120](https://nvd.nist.gov/vuln/detail/CVE-2026-155120) | P1 重点关注 | CVSS 10.0 | 披露 2026-12-18 | 入库 2026-12-18
复现: 值得
参考: [参考](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015)

### CVE-2026-155121
[CVE-2026-155121](https://nvd.nist.gov/vuln/detail/CVE-2026-155121) | P1 重点关注 | CVSS 10.0 | 披露 2026-12-18 | 入库 2026-12-18
复现: 值得
参考: [参考](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015)

### CVE-2026-155217
[CVE-2026-155217](https://nvd.nist.gov/vuln/detail/CVE-2026-155217) | P1 重点关注 | CVSS 10.0 | EPSS 3.1% | 披露 2026-12-18 | 入库 2026-12-19
复现: 值得
参考: [参考](https://github.com/vuln-1/vuln/blob/main/Tenda/HG10_HG9_V3.3.0-250113/report-1.md) · [参考](https://vuldb.com/cve/CVE-2026-155217) · [参考](https://vuldb.com/submit/1135693)

### CVE-2026-153406
[CVE-2026-153406](https://nvd.nist.gov/vuln/detail/CVE-2026-153406) | P1 重点关注 | CVSS 10.0 | 披露 2026-12-16 | 入库 2026-12-16
复现: 值得
参考: [参考](https://github.com/qwq-nm/CVE/tree/main/CVE16) · [参考](https://vuldb.com/cve/CVE-2026-153406) · [参考](https://vuldb.com/submit/1129641)

### CVE-2026-150543
[CVE-2026-150543](https://nvd.nist.gov/vuln/detail/CVE-2026-150543) | P1 重点关注 | CVSS 10.0 | 披露 2026-12-17 | 入库 2026-12-18
复现: 值得
影响: Apache(产品与版本待 NVD/厂商补充)
参考: [参考](https://lists.apache.org/thread/cdsdplz88jyroyxxtwsp0c5333tn5xh3)

### CVE-2026-155294
[CVE-2026-155294](https://nvd.nist.gov/vuln/detail/CVE-2026-155294) | P1 重点关注 | Web中间件 | CVSS 10.0 | 披露 2026-12-18 | 入库 2026-12-18
复现: 值得
参考: [参考](https://vuldb.com/cve/CVE-2026-155294) · [参考](https://vuldb.com/submit/1138247) · [参考](https://vuldb.com/vuln/460949)

### CVE-2026-155295
[CVE-2026-155295](https://nvd.nist.gov/vuln/detail/CVE-2026-155295) | P1 重点关注 | Web中间件 | CVSS 10.0 | 披露 2026-12-18 | 入库 2026-12-18
复现: 值得
参考: [参考](https://vuldb.com/cve/CVE-2026-155295) · [参考](https://vuldb.com/submit/1138248) · [参考](https://vuldb.com/vuln/460950)

### CVE-2026-151623
[CVE-2026-151623](https://nvd.nist.gov/vuln/detail/CVE-2026-151623) | P1 重点关注 | Web中间件 | CVSS 10.0 | 披露 2026-12-15 | 入库 2026-12-15
有PoC
复现: 值得
PoC: [Exploit-Index limou89/vul(未验证)(仅README)](https://github.com/limou89/vul)
参考: [参考](https://github.com/limou89/vul/blob/main/Linksys_E2500_tmUnblock.cgi_Authentication_Bypass.md) · [参考](https://vuldb.com/cve/CVE-2026-151623) · [参考](https://vuldb.com/submit/1126346)

### CVE-2026-152979
[CVE-2026-152979](https://nvd.nist.gov/vuln/detail/CVE-2026-152979) | P1 重点关注 | CVSS 10.0 | 披露 2026-12-15 | 入库 2026-12-16
复现: 值得
参考: [参考](https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-5j8j-256g-vvp5) · [参考](https://www.vulncheck.com/advisories/mcp-atlassian-0.22.0-before-0.23.1-authentication-bypass-via-sse-transport)

### CVE-2026-151302
[CVE-2026-151302](https://nvd.nist.gov/vuln/detail/CVE-2026-151302) | P1 重点关注 | Web中间件 | CVSS 10.0 | EPSS 3.2% | 披露 2026-12-14 | 入库 2026-12-15
复现: 值得
参考: [参考](https://github.com/wangjunchao187-beep/vulnerability-report/blob/main/Tenda_W18E_V2.0_V16.01.0.23(5258)_Command_Injection_Report_EN.docx) · [参考](https://vuldb.com/cve/CVE-2026-151302) · [参考](https://vuldb.com/submit/1122987)

### CVE-2026-152160
[CVE-2026-152160](https://nvd.nist.gov/vuln/detail/CVE-2026-152160) | P1 重点关注 | OA/协同办公 | CVSS 10.0 | 披露 2026-12-15 | 入库 2026-12-15
复现: 值得
参考: [参考](https://github.com/Zhaoyang-haha/NC63-cves/tree/main/04-wakeup-wps-command-injection) · [参考](https://vuldb.com/cve/CVE-2026-152160) · [参考](https://vuldb.com/submit/1097074)

### D-Link摄像头RTSP认证头栈溢出
[CVE-2026-145892](https://nvd.nist.gov/vuln/detail/CVE-2026-145892) | P1 重点关注 | 视频监控 | CVSS 10.0 | 披露 2026-12-07 | 入库 2026-12-08
远程攻击者向RTSP服务提交超长Username，ValidateAuthorizationHeader发生栈溢出，可致崩溃或执行代码
复现: 值得 — 未授权RTSP请求，Username字段超长触发溢出 · 影响面: 公网暴露的IP摄像头，默认开RTSP
处置: 关注厂商固件更新，关闭RTSP或将端口限制在内网
参考: [参考](https://github.com/Zimo-666/D-Link-DCS-6501LH-cves/tree/main/03-rtsp-digest-username-overflow) · [参考](https://vuldb.com/cve/CVE-2026-145892) · [参考](https://vuldb.com/submit/1096285)

### D-Link StreamProxy栈溢出
[CVE-2026-145893](https://nvd.nist.gov/vuln/detail/CVE-2026-145893) | P1 重点关注 | 视频监控 | CVSS 10.0 | 披露 2026-12-07 | 入库 2026-12-08
远程攻击者构造超长Content-Length请求打mydlink StreamProxy的ExecuteOneAccept，造成栈溢出
复现: 值得 — 向StreamProxy端口发送超长Content-Length请求 · 影响面: 网络摄像头，mydlink代理常暴露
处置: 关注厂商固件更新，限制StreamProxy端口对外访问
参考: [参考](https://github.com/Zimo-666/D-Link-DCS-6501LH-cves/tree/main/04-streamproxy-content-length-body-overflow) · [参考](https://vuldb.com/cve/CVE-2026-145893) · [参考](https://vuldb.com/submit/1096286)

### D-Link StreamProxy解析溢出
[CVE-2026-145894](https://nvd.nist.gov/vuln/detail/CVE-2026-145894) | P1 重点关注 | 视频监控 | CVSS 10.0 | 披露 2026-12-07 | 入库 2026-12-08
远程攻击者操纵长度字段使GetContentlen计算溢出，触发栈缓冲区溢出，可致崩溃或代码执行
复现: 值得 — 构造畸形长度字段请求，经StreamProxy进入GetContentlen · 影响面: 网络摄像头，mydlink代理常暴露
处置: 关注厂商固件更新，限制StreamProxy端口对外访问
参考: [参考](https://github.com/Zimo-666/D-Link-DCS-6501LH-cves/tree/main/05-streamproxy-content-length-header-overflow) · [参考](https://vuldb.com/cve/CVE-2026-145894) · [参考](https://vuldb.com/submit/1096287)

### TOTOLINK CA1200登录认证绕过
[CVE-2026-144988](https://nvd.nist.gov/vuln/detail/CVE-2026-144988) | P1 重点关注 | Web中间件 | CVSS 10.0 | 披露 2026-12-05 | 入库 2026-12-05
远程攻击者可构造 authCode 绕过登录认证，控制设备管理面
复现: 值得 — 入口Form_Login的authCode参数，构造值绕过认证 · 影响面: PoE无线AP/路由器，管理面暴露
处置: 升级至厂商修复固件；临时限制Web管理接口访问
参考: [参考](https://vuldb.com/cve/CVE-2026-144988) · [参考](https://vuldb.com/submit/1097351) · [参考](https://vuldb.com/vuln/449766)

### DIR-X1860Z栈溢出RCE
[CVE-2026-138278](https://nvd.nist.gov/vuln/detail/CVE-2026-138278) | P1 重点关注 | 网络设备 | CVSS 10.0 | 披露 2026-11-29 | 入库 2026-11-30
远程攻击者可通过routerd处理key_index参数触发栈缓冲区溢出，可能导致任意代码执行或设备崩溃。
复现: 值得 — 向routerd的key_index参数发送超长输入触发栈溢出；需管理/服务接口可达 · 影响面: SOHO路由器，公网边界暴露
处置: 升级至厂商修复版本；临时限制管理接口并过滤key_index参数
参考: [参考](https://github.com/jiangnandiyishenqin/D-link-DIR-X1860Z) · [参考](https://vuldb.com/cve/CVE-2026-138278) · [参考](https://vuldb.com/submit/1074425)

### D-Link DI-8100 远程堆溢出
[CVE-2026-138391](https://nvd.nist.gov/vuln/detail/CVE-2026-138391) | P1 重点关注 | 网络设备 | CVSS 10.0 | 披露 2026-11-30 | 入库 2026-11-30
远程攻击者向jhttpd的httpd_do_recv发送特制请求触发堆溢出,可致设备崩溃或被完全控制
复现: 值得 — 入口为jhttpd的httpd_do_recv收包逻辑,发送超长请求即可触发堆溢出 · 影响面: SOHO路由器,常暴露于公网边界
处置: 跟进厂商固件更新;将HTTP管理接口限制在内网,禁止公网暴露
参考: [参考](https://c0bn2osv604.feishu.cn/wiki/HEKQwg5ueixsoGkwhrQcC3xZnuf?from=from_copylink) · [参考](https://vuldb.com/cve/CVE-2026-138391) · [参考](https://vuldb.com/submit/1078090)

### Tenda AC10U Telnet缺失认证
[CVE-2026-138091](https://nvd.nist.gov/vuln/detail/CVE-2026-138091) | P1 重点关注 | CVSS 10.0 | 披露 2026-11-28 | 入库 2026-11-29
远程攻击者可未授权调用/goform/telnet开启Telnet，获取设备控制权
复现: 值得 — 调用/goform/telnet即可；需Web管理接口可达 · 影响面: 路由器Web管理面，可能暴露公网
处置: 升级固件，禁用Telnet并限制/goform管理接口访问
参考: [参考](https://github.com/qwq-nm/CVE/tree/18f733ab4be59979078a45fe74420c76b5deccdb/CVE4) · [参考](https://vuldb.com/cve/CVE-2026-138091) · [参考](https://vuldb.com/submit/1071535)

### TRENDnet路由器UPnP命令注入
[CVE-2026-138004](https://nvd.nist.gov/vuln/detail/CVE-2026-138004) | P1 重点关注 | CVSS 10.0 | 披露 2026-11-27 | 入库 2026-11-28
远程攻击者向UPnP的/soap.cgi接口service参数注入命令,以系统权限执行
复现: 值得 — 向/soap.cgi的service参数注入命令,无需认证 · 影响面: SOHO路由器,UPnP常暴露公网
处置: 暂无官方修复,停用UPnP或限制/soap.cgi公网访问
参考: [参考](https://gist.github.com/qwq-nm/251e7963d59f41beea2c7ad5ff7ca39f) · [参考](https://vuldb.com/cve/CVE-2026-138004) · [参考](https://vuldb.com/submit/1066849)

### ruflo 未授权命令注入RCE
[CVE-2026-59726](https://nvd.nist.gov/vuln/detail/CVE-2026-59726) | P1 重点关注 | 数据库 | CVSS 10.0 | EPSS 6.2% | 披露 2026-11-24 | 入库 2026-11-24
nuclei 模板 | PoC 源码可用 | 开源,可源码审计复现
未授权攻击者可调用tools/call执行terminal_execute，获取容器shell并窃取API密钥。
复现: 值得 — 未授权调用 tools/call 的 terminal_execute 参数 · 影响面: npm AI桥接容器，泄露API密钥
处置: 升级至 3.16.3 并轮换泄露的 API 密钥
影响: npm:ruflo < 3.16.3(修复: 3.16.3)
PoC: [EDB-52705](https://www.exploit-db.com/exploits/52705) · [Exploit-Index HORKimhab/CVE-2026-59726(未验证)(仅README)](https://github.com/HORKimhab/CVE-2026-59726) · [Exploit-Index ruvnet/ruflo(未验证)(有源码)](https://github.com/ruvnet/ruflo)

### hexpm Erlang反序列化RCE
[CVE-2026-129514](https://nvd.nist.gov/vuln/detail/CVE-2026-129514) | P0 立即处置 | CVSS 10.0 | 披露 2026-11-24 | 入库 2026-11-25
PoC 源码可用
未授权远程攻击者可提交恶意 Erlang 外部项请求体，反序列化执行系统命令。
复现: 值得 — 向 hexpm 接口提交 vnd.hex+erlang 恶意项 · 影响面: Elixir包仓库服务，供应链风险
处置: 立即升级修复版本，限制 hex+erlang 解析
PoC: [hoarseprairie/CVE-2026-129514-Poc 0★(有源码)](https://github.com/hoarseprairie/CVE-2026-129514-Poc)
参考: [参考](https://cna.erlef.org/cves/CVE-2026-129514.html) · [参考](https://github.com/hexpm/hexpm/commit/379b0a29bcc95164249f38ad7d772a37a8ff9533) · [参考](https://github.com/hexpm/hexpm/commit/ab1bbcef7cc8395d1056d3b1aa6a174353492d59)

### TOTOLINK A7100RU命令注入
[CVE-2026-134882](https://nvd.nist.gov/vuln/detail/CVE-2026-134882) | P1 重点关注 | CVSS 10.0 | EPSS 2.5% | 披露 2026-11-23 | 入库 2026-11-24
PoC 源码可用
远程攻击者向cstecgi.cgi的exportOvpn接口提交恶意Username，注入并执行系统命令
复现: 值得 — 向/cgi-bin/cstecgi.cgi的exportOvpn接口Username参数注入命令 · 影响面: 家用/小型办公路由器，常暴露公网
处置: 升级A7100RU固件；无法升级则限制管理接口暴露
PoC: [cveForge/CVE-2026-134882 0★(有源码)](https://github.com/cveForge/CVE-2026-134882)
参考: [参考](https://vuldb.com/cve/CVE-2026-134882) · [参考](https://vuldb.com/submit/1054781) · [参考](https://vuldb.com/vuln/442238)

### D-Link DIR-600L GENA接口命令注入
[CVE-2026-133493](https://nvd.nist.gov/vuln/detail/CVE-2026-133493) | P1 重点关注 | 网络设备 | CVSS 10.0 | 披露 2026-11-20 | 入库 2026-11-20
远程攻击者可经gena.cgi的GENA处理逻辑拼接系统命令，以设备权限执行任意指令并完全控制路由器。
复现: 值得 — 未授权访问/gena.cgi的GENA处理入口，经未过滤参数注入系统命令。 · 影响面: 家用/小型办公路由器，常暴露公网
处置: 关注厂商固件更新；无法修复时禁用GENA/UPnP并禁止公网访问管理面。
参考: [参考](https://github.com/ruanyi101/router-firmware-security-advisories/blob/main/router-firmware-GitHub-advisories/related-findings/D-Link-DIR-600L-gena-cgi-command-injection-affected-model.md) · [参考](https://vuldb.com/cve/CVE-2026-133493) · [参考](https://vuldb.com/submit/1049874)

### 3DEXPERIENCE启动器反序列化RCE
[CVE-2026-93664](https://nvd.nist.gov/vuln/detail/CVE-2026-93664) | P1 重点关注 | CVSS 10.0 | 披露 2026-11-16 | 入库 2026-11-17
未授权攻击者向Station Launcher提交恶意序列化数据即可远程执行代码
复现: 值得 — 向启动器服务发送构造的序列化对象，观察反序列化执行链 · 影响面: 企业PLM平台全线版本，客户端与服务端
处置: 联系厂商获取修复版本，隔离启动器相关端口访问
参考: [参考](https://www.3ds.com/trust-center/security/security-advisories/cve-2026-93664)

### WebLogic TopLink未认证RCE
[CVE-2026-91569](https://nvd.nist.gov/vuln/detail/CVE-2026-91569) | P1 重点关注 | Web中间件 | CVSS 10.0 | 披露 2026-11-17 | 入库 2026-11-17
未认证攻击者经HTTP访问TopLink Integration组件即可远程执行代码，完全控制WebLogic
复现: 值得 — 未授权经HTTP访问TopLink Integration组件接口 · 影响面: Java中间件，常承载核心业务并暴露内网
处置: 应用Oracle CPU补丁；限制TopLink组件对外暴露
影响: Oracle(产品与版本待 NVD/厂商补充)
参考: [参考](https://www.oracle.com/security-alerts/cspunov2026.html)

### Linksys路由器ping参数命令注入
[CVE-2026-121932](https://nvd.nist.gov/vuln/detail/CVE-2026-121932) | P1 重点关注 | CVSS 10.0 | 披露 2026-11-04 | 入库 2026-11-04
攻击者可远程向wizard接口的ping_ip参数注入系统命令，以高权限执行任意指令控制设备。
复现: 值得 — 未授权POST /wizard/apply.cgi，在ping_ip/traceroute_ip注入命令 · 影响面: 家用/小型办公无线路由器
处置: 暂无官方修复，限制wizard接口访问并隔离设备管理面
参考: [参考](https://github.com/Zimo-666/E5350-cves/tree/main/01-wizard-preauth-command-injection) · [参考](https://vuldb.com/cve/CVE-2026-121932) · [参考](https://vuldb.com/submit/1024275)

### WS_FTP未授权泄露管理员凭据
[CVE-2026-84295](https://nvd.nist.gov/vuln/detail/CVE-2026-84295) | P1 重点关注 | 操作系统 | CVSS 10.0 | 披露 2026-10-29 | 入库 2026-10-30
未授权远程攻击者可读取敏感信息获取管理员凭据，进而接管文件传输服务器
复现: 值得 — 未授权访问WS_FTP管理/配置相关接口读取凭据，需Windows部署 · 影响面: 边界文件传输服务器，常暴露公网
处置: 升级至2024.0.6或2025.0.3及之后版本
参考: [参考](https://progress.lightning.force.com/lightning/r/Knowledge__kav/ka7Pb000001vl86IAA/view)

### LXD证书校验缺陷可接管集群
[CVE-2026-112816](https://nvd.nist.gov/vuln/detail/CVE-2026-112816) | P1 重点关注 | CVSS 10.0 | 披露 2026-10-30 | 入库 2026-10-30
未授权攻击者用特制证书链冒充受信客户端，完全控制LXD集群与虚机
复现: 值得 — 向LXD HTTPS监听发送特制证书链冒充受信客户端 · 影响面: 容器/虚机管理面，集群接管风险
处置: 升级至6.10.1/5.21.9等修复版本
影响: Ubuntu(产品与版本待 NVD/厂商补充)
参考: [参考](https://discourse.ubuntu.com/t/lxd-4-0-15-lts-has-been-released/90571) · [参考](https://discourse.ubuntu.com/t/lxd-5-0-11-lts-has-been-released/90570/1) · [参考](https://discourse.ubuntu.com/t/lxd-5-21-9-lts-has-been-released/90565/1)

### SOA Suite 未认证 T3/IIOP
[CVE-2026-91216](https://nvd.nist.gov/vuln/detail/CVE-2026-91216) | P0 立即处置 | OA/协同办公 | CVSS 10.0 | 披露 2026-10-20 | 入库 2026-10-20
未认证攻击者可通过网络经 T3/IIOP 访问 SOA Suite Fabric Layer，轻松入侵并控制该产品。
复现: 值得 — 未授权经 T3/IIOP 访问 Fabric Layer，需 SOA Suite 实例 · 影响面: Oracle SOA Suite，企业内网/OA
处置: 应用 Oracle 补丁，限制 T3/IIOP 访问并隔离管理网络
影响: Oracle(产品与版本待 NVD/厂商补充)
参考: [参考](https://www.oracle.com/security-alerts/cpuoct2026.html)

### SOA Suite 未认证 T3/IIOP
[CVE-2026-91221](https://nvd.nist.gov/vuln/detail/CVE-2026-91221) | P0 立即处置 | OA/协同办公 | CVSS 10.0 | 披露 2026-10-20 | 入库 2026-10-20
未认证攻击者可通过网络经 T3/IIOP 访问 SOA Suite Fabric Layer，轻松入侵并控制该产品。
复现: 值得 — 未授权经 T3/IIOP 访问 Fabric Layer，需 SOA Suite 实例 · 影响面: Oracle SOA Suite，企业内网/OA
处置: 应用 Oracle 补丁，限制 T3/IIOP 访问并隔离管理网络
影响: Oracle(产品与版本待 NVD/厂商补充)
参考: [参考](https://www.oracle.com/security-alerts/cpuoct2026.html)

### SOA Suite 未认证 HTTP 高危
[CVE-2026-91231](https://nvd.nist.gov/vuln/detail/CVE-2026-91231) | P0 立即处置 | OA/协同办公 | CVSS 10.0 | 披露 2026-10-20 | 入库 2026-10-20
未认证攻击者可通过 HTTP 访问 SOA Suite Adapters 组件，轻松入侵并控制该产品。
复现: 值得 — 未授权访问 Adapters HTTP 入口，需定位 SOA Suite 服务 · 影响面: Oracle SOA Suite，企业内网/OA
处置: 应用 Oracle 补丁，限制 Adapters HTTP 访问并隔离管理网络
影响: Oracle(产品与版本待 NVD/厂商补充)
参考: [参考](https://www.oracle.com/security-alerts/cpuoct2026.html)

### Wavlink路由器堆溢出 未认证远程
[CVE-2026-110958](https://nvd.nist.gov/vuln/detail/CVE-2026-110958) | P1 重点关注 | CVSS 10.0 | 披露 2026-10-15 | 入库 2026-10-15
PoC 源码可用
未认证攻击者可向WN530HG4B管理接口发送构造请求触发堆溢出，导致设备崩溃或被远程控制。
复现: 值得 — 向设备HTTP管理接口发送构造请求，触发堆溢出 · 影响面: SOHO路由器，公网边界设备
处置: 暂无官方修复，建议关闭WAN侧管理并限制访问
PoC: [shlln/CVE-2026-110958 0★(有源码)](https://github.com/shlln/CVE-2026-110958)
参考: [参考](https://dl.wavlink.com/firmware/RD/WN530BE2_WAVLINK-WO-2026-09-24-841a51c6d5_tclinux.bin) · [参考](https://drive.google.com/file/d/12OOh8g9YDCbD-Q4cc52J6TH9KuOoD44A/view?usp=drive_link) · [参考](https://vuldb.com/cve/CVE-2026-110958)

### ColdFusion任意文件上传RCE
[CVE-2026-105899](https://nvd.nist.gov/vuln/detail/CVE-2026-105899) | P1 重点关注 | Web中间件 | CVSS 10.0 | 披露 2026-10-13 | 入库 2026-10-14
攻击者可上传危险类型文件，无需用户交互即可执行任意代码，CVSS 10。
复现: 值得 — 定位上传接口，构造危险类型文件验证代码执行 · 影响面: ColdFusion服务，常暴露公网
处置: 升级ColdFusion至厂商修复版本，限制上传与公网暴露
影响: Adobe(产品与版本待 NVD/厂商补充)
参考: [参考](https://www.adobe.com/trust/security/products/coldfusion/apsb26-144.html)

### ColdFusion代码注入RCE
[CVE-2026-106624](https://nvd.nist.gov/vuln/detail/CVE-2026-106624) | P1 重点关注 | Web中间件 | CVSS 10.0 | 披露 2026-10-13 | 入库 2026-10-14
攻击者可通过代码生成缺陷注入代码执行任意命令，无需用户交互，CVSS 10。
复现: 值得 — 代码生成入口，注入表达式验证RCE · 影响面: ColdFusion服务，常暴露公网
处置: 升级至修复版本，限制ColdFusion接口访问
影响: Adobe(产品与版本待 NVD/厂商补充)
参考: [参考](https://www.adobe.com/trust/security/products/coldfusion/apsb26-144.html)

### D-Link路由器HNAP未认证命令注入
[CVE-2026-110536](https://nvd.nist.gov/vuln/detail/CVE-2026-110536) | P1 重点关注 | 网络设备 | CVSS 10.0 | 披露 2026-10-14 | 入库 2026-10-14
远程未认证攻击者向HNAP CGI接口SOAPACTION参数注入命令,可完全控制设备。
复现: 值得 — 未授权请求/htdocs/cgibin,SOAPACTION头注入系统命令 · 影响面: 消费级路由器,HNAP接口易暴露公网
处置: 该型号已停止支持,建议停用或更换设备,勿将HNAP接口暴露公网
参考: [参考](https://github.com/Walnut1337/Command-Injection-DIR-868L/blob/main/ADVISORY.md) · [参考](https://github.com/Walnut1337/Command-Injection-DIR-868L/tree/main/poc) · [参考](https://vuldb.com/cve/CVE-2026-110536)

### CVE-2026-93605
[CVE-2026-93605](https://nvd.nist.gov/vuln/detail/CVE-2026-93605) | P1 重点关注 | CVSS 10.0 | EPSS 0.7% | 披露 2026-10-07 | 入库 2026-10-08
开源,可源码审计复现
复现: 值得
影响: npm:vm2 <= 3.12.0(修复: 3.12.1)

### CVE-2026-102255
[CVE-2026-102255](https://nvd.nist.gov/vuln/detail/CVE-2026-102255) | P1 重点关注 | CVSS 10.0 | 披露 2026-10-07 | 入库 2026-10-08
复现: 值得

### CVE-2025-70518
[CVE-2025-70518](https://nvd.nist.gov/vuln/detail/CVE-2025-70518) | P1 重点关注 | CVSS 10.0 | 披露 2026-10-07 | 入库 2026-10-08
复现: 值得

### CVE-2026-76482
[CVE-2026-76482](https://nvd.nist.gov/vuln/detail/CVE-2026-76482) | P1 重点关注 | 网络设备 | CVSS 10.0 | 披露 2026-10-07 | 入库 2026-10-08
复现: 值得

### CVE-2026-55393
[CVE-2026-55393](https://nvd.nist.gov/vuln/detail/CVE-2026-55393) | CVSS 10.0 | 披露 2026-10-01 | 入库 2026-10-08
复现: 值得
参考: [参考](https://github.com/mandiant/Vulnerability-Disclosures/blob/master/2026/MNDT-2026-0029.md)

### CVE-2026-100103
[CVE-2026-100103](https://nvd.nist.gov/vuln/detail/CVE-2026-100103) | 安全设备 | CVSS 10.0 | 披露 2026-10-05 | 入库 2026-10-08
复现: 值得
参考: [参考](https://portal.perforce.com/s/cve/a91Qi000003FE8zIAG/authentication-bypass-via-default-auth-token-in-p4search)

### CVE-2026-32579
[CVE-2026-32579](https://nvd.nist.gov/vuln/detail/CVE-2026-32579) | P1 重点关注 | CMS | CVSS 10.0 | EPSS 0.5% | 披露 2026-10-06 | 入库 2026-10-07
复现: 值得

### CVE-2026-39770
[CVE-2026-39770](https://nvd.nist.gov/vuln/detail/CVE-2026-39770) | P1 重点关注 | CVSS 10.0 | EPSS 0.4% | 披露 2026-10-06 | 入库 2026-10-07
复现: 值得

### CVE-2026-39773
[CVE-2026-39773](https://nvd.nist.gov/vuln/detail/CVE-2026-39773) | P1 重点关注 | CVSS 10.0 | EPSS 0.3% | 披露 2026-10-06 | 入库 2026-10-07
复现: 值得

### CVE-2026-63688
[CVE-2026-63688](https://nvd.nist.gov/vuln/detail/CVE-2026-63688) | P1 重点关注 | CVSS 10.0 | 披露 2026-10-06 | 入库 2026-10-07
复现: 值得

### CVE-2026-63692
[CVE-2026-63692](https://nvd.nist.gov/vuln/detail/CVE-2026-63692) | P1 重点关注 | CVSS 10.0 | 披露 2026-10-06 | 入库 2026-10-07
复现: 值得

### CVE-2026-100721
[CVE-2026-100721](https://nvd.nist.gov/vuln/detail/CVE-2026-100721) | P1 重点关注 | 边界设备/VPN | CVSS 10.0 | EPSS 0.4% | 披露 2026-10-05 | 入库 2026-10-06
PoC 源码可用 | 开源,可源码审计复现
复现: 值得
影响: npm:vm2 <= 3.12.1(修复: 3.12.2)
PoC: [murrez/CVE-2026-100721 0★(有源码)](https://github.com/murrez/CVE-2026-100721)

### CVE-2026-105284
[CVE-2026-105284](https://nvd.nist.gov/vuln/detail/CVE-2026-105284) | P1 重点关注 | OA/协同办公 | CVSS 10.0 | EPSS 0.8% | 披露 2026-10-05 | 入库 2026-10-06
复现: 值得

### CVE-2026-105285
[CVE-2026-105285](https://nvd.nist.gov/vuln/detail/CVE-2026-105285) | P1 重点关注 | CVSS 10.0 | EPSS 1.1% | 披露 2026-10-05 | 入库 2026-10-06
复现: 值得

### CVE-2026-92946
[CVE-2026-92946](https://nvd.nist.gov/vuln/detail/CVE-2026-92946) | P1 重点关注 | 开发库/依赖 | CVSS 10.0 | EPSS 0.9% | 披露 2026-10-05 | 入库 2026-10-06
开源,可源码审计复现
复现: 值得
影响: npm:vm2 <= 3.11.6(修复: 3.11.7)

### CVE-2026-92955
[CVE-2026-92955](https://nvd.nist.gov/vuln/detail/CVE-2026-92955) | P1 重点关注 | CVSS 10.0 | EPSS 0.7% | 披露 2026-10-05 | 入库 2026-10-06
开源,可源码审计复现
复现: 值得
影响: npm:vm2 <= 3.11.7(修复: 3.11.8)

### CVE-2026-105135
[CVE-2026-105135](https://nvd.nist.gov/vuln/detail/CVE-2026-105135) | P1 重点关注 | CVSS 10.0 | 披露 2026-10-04 | 入库 2026-10-04
复现: 值得

### CVE-2026-159640
[CVE-2026-159640](https://nvd.nist.gov/vuln/detail/CVE-2026-159640) | P1 重点关注 | CVSS 9.9 | 披露 2026-12-25 | 入库 2026-12-25
复现: 值得
参考: [参考](https://github.com/Dokploy/dokploy/blob/v0.30.6/packages/server/src/db/schema/patch.ts#L56-L63) · [参考](https://github.com/Dokploy/dokploy/blob/v0.30.6/packages/server/src/services/patch.ts#L136-L176) · [参考](https://github.com/Dokploy/dokploy/commit/0c424ec35de5570cce692a25cd08dd3cab7dec29)

### CVE-2026-159562
[CVE-2026-159562](https://nvd.nist.gov/vuln/detail/CVE-2026-159562) | P1 重点关注 | CVSS 9.9 | 披露 2026-12-24 | 入库 2026-12-25
复现: 值得
参考: [参考](https://github.com/argoproj/argo-cd/security/advisories/GHSA-32j2-vqvw-hj3m) · [参考](https://www.vulncheck.com/advisories/argo-cd-1.8.0-before-3.4.19-3.5.0-before-3.5.13-and-3.6.0-before-3.6.7-rce-via-symlinks-into-git)

### CVE-2026-159564
[CVE-2026-159564](https://nvd.nist.gov/vuln/detail/CVE-2026-159564) | P1 重点关注 | CVSS 9.9 | 披露 2026-12-24 | 入库 2026-12-25
复现: 值得
参考: [参考](https://github.com/argoproj/argo-cd/security/advisories/GHSA-43vj-mr2c-f2gw) · [参考](https://www.vulncheck.com/advisories/argo-cd-2.1.0-before-3.4.19-3.5.0-before-3.5.13-and-3.6.0-before-3.6.7-rce-via-kustomize-helm-releasename)

### CVE-2026-119016
[CVE-2026-119016](https://nvd.nist.gov/vuln/detail/CVE-2026-119016) | P1 重点关注 | CVSS 9.9 | 披露 2026-12-22 | 入库 2026-12-23
复现: 值得
影响: Adobe(产品与版本待 NVD/厂商补充)
参考: [参考](https://www.adobe.com/trust/security/products/aem-forms/apsb26-240.html)

### CVE-2026-158536
[CVE-2026-158536](https://nvd.nist.gov/vuln/detail/CVE-2026-158536) | P1 重点关注 | OA/协同办公 | CVSS 9.9 | 披露 2026-12-23 | 入库 2026-12-23
复现: 值得
参考: [参考](https://gist.github.com/wyxstarry/1166af7326a1a3762a9c2c87901432db) · [参考](https://vuldb.com/cve/CVE-2026-158536) · [参考](https://vuldb.com/submit/1143906)

### CVE-2026-158145
[CVE-2026-158145](https://nvd.nist.gov/vuln/detail/CVE-2026-158145) | P1 重点关注 | CVSS 9.9 | EPSS 3.2% | 披露 2026-12-23 | 入库 2026-12-24
复现: 值得
参考: [参考](https://github.com/nenghun/IoT/blob/main/Panabit/WRITE/Panabit_ajax_terminal_runcmd_rce.md) · [参考](https://vuldb.com/cve/CVE-2026-158145) · [参考](https://vuldb.com/submit/1122157)

### CVE-2026-156910
[CVE-2026-156910](https://nvd.nist.gov/vuln/detail/CVE-2026-156910) | P1 重点关注 | CVSS 9.9 | 披露 2026-12-22 | 入库 2026-12-23
复现: 值得
参考: [参考](https://github.com/vuln-1/vuln/blob/main/Edimax/IC-5150W_V3.10/report-1.md) · [参考](https://vuldb.com/cve/CVE-2026-156910) · [参考](https://vuldb.com/submit/1113686)

### CVE-2026-119015
[CVE-2026-119015](https://nvd.nist.gov/vuln/detail/CVE-2026-119015) | P1 重点关注 | CVSS 9.9 | 披露 2026-12-22 | 入库 2026-12-23
复现: 值得
影响: Adobe(产品与版本待 NVD/厂商补充)
参考: [参考](https://www.adobe.com/trust/security/products/aem-forms/apsb26-240.html)

### CVE-2026-153047
[CVE-2026-153047](https://nvd.nist.gov/vuln/detail/CVE-2026-153047) | P1 重点关注 | CVSS 9.9 | 披露 2026-12-18 | 入库 2026-12-18
复现: 值得
影响: Ubuntu(产品与版本待 NVD/厂商补充)
参考: [参考](https://discourse.ubuntu.com/t/security-advisory-fixes-available-for-multiple-vulnerabilities-affecting-lxd/93377) · [参考](https://github.com/canonical/lxd/security/advisories/GHSA-5xhv-jp7g-fwpq)

### CVE-2026-153050
[CVE-2026-153050](https://nvd.nist.gov/vuln/detail/CVE-2026-153050) | P1 重点关注 | CVSS 9.9 | 披露 2026-12-18 | 入库 2026-12-18
复现: 值得
影响: Ubuntu(产品与版本待 NVD/厂商补充)
参考: [参考](https://discourse.ubuntu.com/t/security-advisory-fixes-available-for-multiple-vulnerabilities-affecting-lxd/93377) · [参考](https://github.com/canonical/lxd/security/advisories/GHSA-pvgj-qmxc-244m)

### CVE-2026-153053
[CVE-2026-153053](https://nvd.nist.gov/vuln/detail/CVE-2026-153053) | P1 重点关注 | CVSS 9.9 | 披露 2026-12-18 | 入库 2026-12-18
复现: 值得
影响: Ubuntu(产品与版本待 NVD/厂商补充)
参考: [参考](https://discourse.ubuntu.com/t/security-advisory-fixes-available-for-multiple-vulnerabilities-affecting-lxd/93377) · [参考](https://github.com/canonical/lxd/security/advisories/GHSA-wv58-grgp-4xjh)

### CVE-2026-153056
[CVE-2026-153056](https://nvd.nist.gov/vuln/detail/CVE-2026-153056) | P1 重点关注 | CVSS 9.9 | 披露 2026-12-18 | 入库 2026-12-18
复现: 值得
影响: Ubuntu(产品与版本待 NVD/厂商补充)
参考: [参考](https://discourse.ubuntu.com/t/security-advisory-fixes-available-for-multiple-vulnerabilities-affecting-lxd/93377) · [参考](https://github.com/canonical/lxd/security/advisories/GHSA-6vv6-2xcf-pj85)

### CVE-2026-153034
[CVE-2026-153034](https://nvd.nist.gov/vuln/detail/CVE-2026-153034) | P1 重点关注 | CVSS 9.9 | 披露 2026-12-18 | 入库 2026-12-18
复现: 值得
影响: Ubuntu(产品与版本待 NVD/厂商补充)
参考: [参考](https://discourse.ubuntu.com/t/security-advisory-fixes-available-for-multiple-vulnerabilities-affecting-lxd/93377) · [参考](https://github.com/canonical/lxd/security/advisories/GHSA-9423-rjr5-j2vw)

### CVE-2026-154329
[CVE-2026-154329](https://nvd.nist.gov/vuln/detail/CVE-2026-154329) | P1 重点关注 | 操作系统 | CVSS 9.9 | EPSS 0.8% | 披露 2026-12-16 | 入库 2026-12-19
复现: 值得
参考: [参考](https://access.redhat.com/security/cve/CVE-2026-133354) · [参考](https://access.redhat.com/security/cve/CVE-2026-154329) · [参考](https://access.redhat.com/security/vulnerabilities/RHSB-2026-022)

### CVE-2026-150496
[CVE-2026-150496](https://nvd.nist.gov/vuln/detail/CVE-2026-150496) | P1 重点关注 | CVSS 9.9 | EPSS 0.9% | 披露 2026-12-12 | 入库 2026-12-15
复现: 值得
参考: [参考](https://access.redhat.com/security/cve/CVE-2026-133354) · [参考](https://access.redhat.com/security/cve/CVE-2026-150496) · [参考](https://access.redhat.com/security/vulnerabilities/RHSB-2026-022)

### CVE-2026-16884
[CVE-2026-16884](https://nvd.nist.gov/vuln/detail/CVE-2026-16884) | P1 重点关注 | ERP/业务系统 | CVSS 9.9 | 披露 2026-11-07 | 入库 2026-11-07
复现: 值得
参考: [参考](https://www.ibm.com/support/pages/node/7295635)

### CVE-2026-16920
[CVE-2026-16920](https://nvd.nist.gov/vuln/detail/CVE-2026-16920) | P1 重点关注 | CVSS 9.9 | 披露 2026-11-07 | 入库 2026-11-07
复现: 值得
参考: [参考](https://www.ibm.com/support/pages/node/7295635)

### CVE-2026-17049
[CVE-2026-17049](https://nvd.nist.gov/vuln/detail/CVE-2026-17049) | P1 重点关注 | ERP/业务系统 | CVSS 9.9 | 披露 2026-11-07 | 入库 2026-11-07
复现: 值得
参考: [参考](https://www.ibm.com/support/pages/node/7295635)

### WAVLINK WN553X1-B命令注入
[CVE-2026-120231](https://nvd.nist.gov/vuln/detail/CVE-2026-120231) | P1 重点关注 | 边界设备/VPN | CVSS 9.9 | 披露 2026-11-01 | 入库 2026-11-01
远程攻击者经WN553X1-B管理面注入系统命令，可取得设备完全控制权，CVSS 9.9
复现: 值得 — 定位管理面命令下发点，提交构造参数触发系统命令拼接 · 影响面: 无线AP/路由器，管理面常暴露
处置: 升级厂商修复固件；无法升级时限制管理接口公网可达
参考: [参考](https://github.com/senxitoyshuyi-ui/HACKALL/blob/main/WAVLINK%20WN553X1-B%20Router/WAVLINK_WN553X1-B_openvpn_cli_command_injection.md) · [参考](https://vuldb.com/cve/CVE-2026-120231) · [参考](https://vuldb.com/submit/919247)

### WN701AE rule_name命令注入
[CVE-2026-120227](https://nvd.nist.gov/vuln/detail/CVE-2026-120227) | P1 重点关注 | CVSS 9.9 | 披露 2026-11-01 | 入库 2026-11-01
远程攻击者向WN701AE的rule_name参数注入系统命令，可控制设备
复现: 值得 — Web后端rule_name参数拼接命令未过滤，需可达管理接口 · 影响面: 无线AP/路由器，管理面常暴露
处置: 升级厂商修复固件；临时限制管理界面访问来源IP
参考: [参考](https://github.com/pipiyyb/cve/blob/main/WAVLINK%20WN701AE.md) · [参考](https://vuldb.com/cve/CVE-2026-120227) · [参考](https://vuldb.com/submit/918620)

### WN553X1-B ioos命令注入(群组)
[CVE-2026-120228](https://nvd.nist.gov/vuln/detail/CVE-2026-120228) | P1 重点关注 | CVSS 9.9 | 披露 2026-11-01 | 入库 2026-11-01
远程攻击者经ioos服务向group_id/group_name注入命令，取得设备控制权
复现: 值得 — ioos服务sub_416D88，group_id/group_name参数拼接命令 · 影响面: 无线AP/路由器，边界暴露面
处置: 升级厂商修复固件；关闭公网管理面，仅内网受控访问
参考: [参考](https://github.com/senxitoyshuyi-ui/IOT-CVE/blob/main/vulns/WAVLINK%20WN553X1-B%20Router.md) · [参考](https://vuldb.com/cve/CVE-2026-120228) · [参考](https://vuldb.com/submit/919151)

### 数据分析Agent未授权MCP接口RCE
[CVE-2026-163973](https://nvd.nist.gov/vuln/detail/CVE-2026-163973) | P1 重点关注 | CVSS 9.8 | 披露 2027-01-01 | 入库 2027-01-02
未授权攻击者向/api/mcp/servers注册恶意stdio服务，借BROWSER环境变量注入，以应用权限执行命令。
复现: 值得 — 未授权POST /api/mcp/servers注册python3等stdio服务并设BROWSER变量 · 影响面: AI数据分析Agent，内网自建服务
处置: 升级到1.7.2；临时禁止未授权访问该接口并关闭stdio服务注册
参考: [参考](https://github.com/Zafer-Liu/Data-Analysis-Agent/blob/v1.7.1/agent/mcp_manager.py#L170-L192) · [参考](https://github.com/Zafer-Liu/Data-Analysis-Agent/blob/v1.7.1/api/__init__.py#L227-L232) · [参考](https://github.com/Zafer-Liu/Data-Analysis-Agent/blob/v1.7.1/api/mcp.py#L16-L41)

### Kroki未授权TikZ渲染命令注入RCE
[CVE-2026-162920](https://nvd.nist.gov/vuln/detail/CVE-2026-162920) | P1 重点关注 | CVSS 9.8 | EPSS 2.2% | 披露 2026-12-31 | 入库 2027-01-01
未授权攻击者向默认TikZ渲染端点提交恶意图形源码，以容器用户身份执行任意命令
复现: 值得 — POST默认TikZ渲染端点提交含命令的图形源码，无需认证 · 影响面: 内网文档/图表渲染服务，常在CI链路暴露
处置: 升级Kroki至0.37.1及以上，或禁用TikZ渲染端点
参考: [参考](https://github.com/mgieseki/dvisvgm/pull/306) · [参考](https://github.com/yuzutech/kroki/releases/tag/v0.37.1) · [参考](https://github.com/yuzutech/kroki/security/advisories/GHSA-h3hf-44rq-5jfq)

### MikoPBX拨号计划注入致RCE
[CVE-2026-162911](https://nvd.nist.gov/vuln/detail/CVE-2026-162911) | P1 重点关注 | CVSS 9.8 | EPSS 1.2% | 披露 2026-12-31 | 入库 2027-01-01
未认证攻击者通过SIP中继主叫号码注入Asterisk拨号计划，以root执行系统命令
复现: 值得 — 经SIP中继呼入，主叫号码含)与:注入ExecIf触发命令执行 · 影响面: IP语音总机，常暴露于公网SIP中继
处置: 升级至2026.12.32及以上，过滤SIP主叫号码特殊字符
参考: [参考](https://github.com/mikopbx/Core/blob/2026.11.1/src/Core/Asterisk/Configs/Generators/Extensions/IncomingContexts.php#L280) · [参考](https://github.com/mikopbx/Core/commit/ce550b03562445fefec12a770439f15319d34e6b) · [参考](https://github.com/mikopbx/Core/commit/f9fb8eb18f7af7d59b4c76f7dc6f3adc2a0a82db)

### Pexip会议节点越界写可远程执行代码
[CVE-2026-156884](https://nvd.nist.gov/vuln/detail/CVE-2026-156884) | P1 重点关注 | CVSS 9.8 | 披露 2027-01-01 | 入库 2027-01-01
远程攻击者可向会议节点发送畸形输入触发越界写，以非特权用户执行代码或致服务中止。
复现: 值得 — 向会议节点暴露服务接口发送畸形输入，触发越界写致中止或代码执行。 · 影响面: 视频会议边界节点，常暴露公网
处置: 升级至41.3或42.2及以上；临时限制会议节点公网访问。
参考: [参考](https://docs.pexip.com/admin/security_bulletins.htm)

### GitLab密码重置认证绕过
[CVE-2026-160458](https://nvd.nist.gov/vuln/detail/CVE-2026-160458) | P1 重点关注 | 安全设备 | CVSS 9.8 | EPSS 1.0% | 披露 2026-12-30 | 入库 2026-12-31
无需邮箱访问，仅知用户名和邮箱即可生成有效重置链接并重置密码接管账户
复现: 值得 — 未授权访问/id/页面，已知用户名和邮箱生成重置链接 · 影响面: 代码托管平台，常暴露公网
处置: 升级至修复版本，限制/id/页面访问并启用MFA
影响: GitLab(产品与版本待 NVD/厂商补充)
参考: [参考](https://cinc.sh/blog/2026/12/cve-2026-160458-oc-id-links/) · [参考](https://docs.chef.io/versions/) · [参考](https://gitlab.com/cinc-project/upstream/chef-server/-/commit/8264485419481d1a9b6b0181a77a85ce1a3f5cd8)

### AVideo直播发布接口命令注入
[CVE-2026-64625](https://nvd.nist.gov/vuln/detail/CVE-2026-64625) | P1 重点关注 | 开发库/依赖 | CVSS 9.8 | EPSS 0.4% | 披露 2026-12-30 | 入库 2026-12-31
开源,可源码审计复现
访问Live/on_publish.php传入含$()或反引号的参数可绕过转义执行命令，影响29.0及之前版本。
复现: 值得 — 未授权访问plugin/Live/on_publish.php，参数中含$()或反引号 · 影响面: 开源视频直播平台,可暴露公网
处置: 升级AVideo至29.1.0修复版本
影响: composer:wwbn/avideo <= 29.0(修复: 29.1.0)

### CVE-2026-160415
[CVE-2026-160415](https://nvd.nist.gov/vuln/detail/CVE-2026-160415) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-26 | 入库 2026-12-27
PoC 源码可用
复现: 值得
PoC: [googlesky/CVE-2026-160415 0★(有源码)](https://github.com/googlesky/CVE-2026-160415)
参考: [参考](https://github.com/volumio/volumio3-backend/blob/bfc5bc242ecdc0e4bdda1dd5eadf831638dd0a94/app/index.js#L1090-L1102) · [参考](https://github.com/volumio/volumio3-backend/blob/bfc5bc242ecdc0e4bdda1dd5eadf831638dd0a94/app/plugins/system_controller/system/index.js#L1696-L1703) · [参考](https://github.com/volumio/volumio3-backend/blob/bfc5bc242ecdc0e4bdda1dd5eadf831638dd0a94/app/plugins/user_interface/websocket/index.js#L329-L337)

### CVE-2026-160131
[CVE-2026-160131](https://nvd.nist.gov/vuln/detail/CVE-2026-160131) | P1 重点关注 | OA/协同办公 | CVSS 9.8 | EPSS 2.3% | 披露 2026-12-26 | 入库 2026-12-27
复现: 值得
参考: [参考](https://gist.github.com/VanyaCherneha/66e906dcbfd15e8b9ada615a20f0e583#file-writeup-smenikdov-libreoffice-convert-md) · [参考](https://github.com/smenikdov/libreoffice-convert/blob/v1.0.5/index.ts#L10-L21) · [参考](https://github.com/smenikdov/libreoffice-convert/commit/87a69ce100c0ce14915982ada0931fa441232a9a)

### CVE-2026-160205
[CVE-2026-160205](https://nvd.nist.gov/vuln/detail/CVE-2026-160205) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-26 | 入库 2026-12-27
复现: 值得
参考: [参考](https://github.com/studio-dots-ai/dots.ocr/blob/36d7248878f181c6257dc1cbd799ae940970444f/demo/demo_gradio_batch.py#L2760-L2777) · [参考](https://github.com/studio-dots-ai/dots.ocr/blob/36d7248878f181c6257dc1cbd799ae940970444f/demo/demo_gradio_batch.py#L534-L565) · [参考](https://github.com/studio-dots-ai/dots.ocr/blob/36d7248878f181c6257dc1cbd799ae940970444f/demo/demo_gradio_batch.py#L624-L660)

### CVE-2026-160222
[CVE-2026-160222](https://nvd.nist.gov/vuln/detail/CVE-2026-160222) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-26 | 入库 2026-12-27
复现: 值得
参考: [参考](https://github.com/daq-tools/kotori/blob/0.29.1/kotori/io/export/plot.py#L228) · [参考](https://github.com/daq-tools/kotori/blob/0.29.1/kotori/io/protocol/influx.py#L40) · [参考](https://github.com/daq-tools/kotori/blob/0.29.1/kotori/io/protocol/util.py#L265-L286)

### CVE-2026-160227
[CVE-2026-160227](https://nvd.nist.gov/vuln/detail/CVE-2026-160227) | P1 重点关注 | 安全设备 | CVSS 9.8 | 披露 2026-12-26 | 入库 2026-12-27
复现: 值得
参考: [参考](https://github.com/PGYER/codefever/blob/5045eab84cfc4bf7565ed9f8b80d940fb46c2a9a/application/controllers/user.php#L240-L268) · [参考](https://github.com/PGYER/codefever/blob/5045eab84cfc4bf7565ed9f8b80d940fb46c2a9a/application/libraries/service/Utility/TOTP.php#L9-L65) · [参考](https://github.com/PGYER/codefever/commit/1a89c07dcfff062eee4fbf43015b9086ed5bd700)

### CVE-2026-160191
[CVE-2026-160191](https://nvd.nist.gov/vuln/detail/CVE-2026-160191) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-26 | 入库 2026-12-27
复现: 值得
参考: [参考](https://siberguvenlik.gov.tr/guvenlik-bildirimleri/detay/tr-26-1820)

### CVE-2026-160235
[CVE-2026-160235](https://nvd.nist.gov/vuln/detail/CVE-2026-160235) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-26 | 入库 2026-12-27
复现: 值得
参考: [参考](https://github.com/ycode/ycode/blob/1.42.2/proxy.ts#L107-L115) · [参考](https://github.com/ycode/ycode/blob/1.42.2/proxy.ts#L36-L58) · [参考](https://github.com/ycode/ycode/commit/b490bba9b506ceed0dda4b1fa57419fd9245788a)

### CVE-2026-150062
[CVE-2026-150062](https://nvd.nist.gov/vuln/detail/CVE-2026-150062) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-26 | 入库 2026-12-26
复现: 值得
参考: [参考](https://support.haivision.com/s/vulnerabilities#target-CVE-2026-150062) · [参考](https://www.haivision.com/products/streamhub-receiver-decoder/)

### CVE-2026-103052
[CVE-2026-103052](https://nvd.nist.gov/vuln/detail/CVE-2026-103052) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-26 | 入库 2026-12-26
复现: 值得
参考: [参考](https://community.rsa.com/s/article/RSA-2026-21-Critical-Security-Update-for-RSA-Authentication-Manager) · [参考](https://community.rsa.com/s/article/RSA-Authentication-Manager-Patch-Updates)

### CVE-2020-37295
[CVE-2020-37295](https://nvd.nist.gov/vuln/detail/CVE-2020-37295) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-24 | 入库 2026-12-25
复现: 值得
参考: [参考](https://github.com/joeyism/node-git-lib/blob/v1.6.0/git.js#L11-L22) · [参考](https://github.com/joeyism/node-git-lib/issues/2) · [参考](https://github.com/joeyism/node-git-lib/pull/5)

### CVE-2026-14284
[CVE-2026-14284](https://nvd.nist.gov/vuln/detail/CVE-2026-14284) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-23 | 入库 2026-12-24
复现: 值得
参考: [参考](https://github.com/keras-team/keras/commit/55888d3becbdbb45dc16a55b489900f911e2dde5) · [参考](https://huntr.com/bounties/98fde685-0b1d-47d0-a477-805715c3de62)

### CVE-2026-158897
[CVE-2026-158897](https://nvd.nist.gov/vuln/detail/CVE-2026-158897) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-23 | 入库 2026-12-24
复现: 值得
参考: [参考](https://github.com/shy3130/tick-stock-panel/blob/v0.1.85/backend/app/api/strategy.py#L428-L448) · [参考](https://github.com/shy3130/tick-stock-panel/blob/v0.1.85/backend/app/api/strategy.py#L665-L670) · [参考](https://github.com/shy3130/tick-stock-panel/blob/v0.1.85/backend/app/strategy/ai_generator.py#L123-L144)

### CVE-2026-158924
[CVE-2026-158924](https://nvd.nist.gov/vuln/detail/CVE-2026-158924) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-23 | 入库 2026-12-24
复现: 值得
参考: [参考](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0006)

### CVE-2026-155818
[CVE-2026-155818](https://nvd.nist.gov/vuln/detail/CVE-2026-155818) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-23 | 入库 2026-12-24
复现: 值得
参考: [参考](https://www.vulncheck.com/advisories/zbtlink-wg3526-and-z8103ax-webapi-set-wifi-client-unauthenticated-command-injection) · [参考](https://www.zbtlink.com/products/wg3526-smart-wifi-wireless-router-4g-dual-band-gigabit-long-range-router-with-sim-card) · [参考](https://www.zbtlink.com/products/z8103ax-outdoor-2975mbps-wifi-6-waterproof-router)

### CVE-2026-146269
[CVE-2026-146269](https://nvd.nist.gov/vuln/detail/CVE-2026-146269) | P1 重点关注 | 操作系统 | CVSS 9.8 | EPSS 0.6% | 披露 2026-12-22 | 入库 2026-12-24
复现: 值得
参考: [参考](https://git.kernel.org/stable/c/34e616231b295ba71371d4dfcf47f677639e7597) · [参考](https://git.kernel.org/stable/c/715fc832e42553716b16b8564f9128cf50a797cf)

### CVE-2026-157121
[CVE-2026-157121](https://nvd.nist.gov/vuln/detail/CVE-2026-157121) | P1 重点关注 | CVSS 9.8 | EPSS 0.6% | 披露 2026-12-23 | 入库 2026-12-24
复现: 值得
参考: [参考](https://www.twcert.org.tw/en/cp-139-11616-dfbe3-2.html) · [参考](https://www.twcert.org.tw/tw/cp-132-11615-a370f-1.html)

### CVE-2026-157122
[CVE-2026-157122](https://nvd.nist.gov/vuln/detail/CVE-2026-157122) | P1 重点关注 | CVSS 9.8 | EPSS 0.6% | 披露 2026-12-23 | 入库 2026-12-24
复现: 值得
参考: [参考](https://www.twcert.org.tw/en/cp-139-11616-dfbe3-2.html) · [参考](https://www.twcert.org.tw/tw/cp-132-11615-a370f-1.html)

### CVE-2026-133008
[CVE-2026-133008](https://nvd.nist.gov/vuln/detail/CVE-2026-133008) | P1 重点关注 | CVSS 9.8 | EPSS 0.5% | 披露 2026-12-23 | 入库 2026-12-24
复现: 值得
参考: [参考](https://siberguvenlik.gov.tr/guvenlik-bildirimleri/detay/tr-26-1807)

### CVE-2026-19235
[CVE-2026-19235](https://nvd.nist.gov/vuln/detail/CVE-2026-19235) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-23 | 入库 2026-12-24
复现: 值得
参考: [参考](https://siberguvenlik.gov.tr/guvenlik-bildirimleri/detay/tr-26-1808)

### XOA updater未授权命令执行
[CVE-2026-91974](https://nvd.nist.gov/vuln/detail/CVE-2026-91974) | P1 重点关注 | 容器/虚拟化 | CVSS 9.8 | EPSS 0.8% | 披露 2026-12-20 | 入库 2026-12-21
未授权攻击者连接/api/updater WebSocket调用update()拉取恶意npm包，以root执行代码。
复现: 值得 — 入口/api/updater WebSocket无鉴权，调用update()指定URL与SHA-1 · 影响面: 虚拟化管理平台XOA，虚拟化控制面
处置: 升级xoa-updater至0.53.0以上，限制管理面网络暴露
参考: [参考](https://github.com/vatesfr/xen-orchestra/security/advisories/GHSA-49m6-wr7w-2vch) · [参考](https://www.vulncheck.com/advisories/xen-orchestra-before-0.53.0-unauthenticated-rce-via-api-updater-websocket)

### OpenGrok未认证HTTP高危漏洞
[CVE-2026-127465](https://nvd.nist.gov/vuln/detail/CVE-2026-127465) | P1 重点关注 | CVSS 9.8 | EPSS 0.5% | 披露 2026-12-20 | 入库 2026-12-21
OpenGrok 存在易利用漏洞，未认证攻击者通过 HTTP 网络访问即可入侵，可能完全控制该服务
复现: 值得 — 未认证经 HTTP 访问 OpenGrok 服务入口触发；细节待公告 · 影响面: 内网代码搜索服务，泄露源码
处置: 按 Oracle 公告升级 OpenGrok；限制 HTTP 访问来源
影响: Oracle(产品与版本待 NVD/厂商补充)
参考: [参考](https://www.oracle.com/security-alerts/all-oracle-cves-outside-other-oracle-public-documents.html)

### CVE-2026-150849
[CVE-2026-150849](https://nvd.nist.gov/vuln/detail/CVE-2026-150849) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-18 | 入库 2026-12-19
复现: 值得
参考: [参考](https://patchstack.com/database/wordpress/plugin/church-admin/vulnerability/wordpress-church-admin-plugin-5-1-16-php-object-injection-vulnerability?_s_id=cve)

### CVE-2026-155119
[CVE-2026-155119](https://nvd.nist.gov/vuln/detail/CVE-2026-155119) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-18 | 入库 2026-12-19
复现: 值得
参考: [参考](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015)

### CVE-2026-128971
[CVE-2026-128971](https://nvd.nist.gov/vuln/detail/CVE-2026-128971) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-18 | 入库 2026-12-18
复现: 值得
参考: [参考](https://offseq.com/en/research/trustlynx-signbox-path-traversal-rce/) · [参考](https://trustlynx.com/blog/post/archive-service-security-advisory-2026-12)

### CVE-2026-144039
[CVE-2026-144039](https://nvd.nist.gov/vuln/detail/CVE-2026-144039) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-18 | 入库 2026-12-18
复现: 值得
参考: [参考](https://patchstack.com/database/wordpress/plugin/wpo365-login/vulnerability/wordpress-wpo365-plugin-45-5-privilege-escalation-vulnerability?_s_id=cve)

### CVE-2026-155912
[CVE-2026-155912](https://nvd.nist.gov/vuln/detail/CVE-2026-155912) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-18 | 入库 2026-12-19
复现: 值得
参考: [参考](https://blog.quarkslab.com/linkpi-enc1-youre-live-as-root.html) · [参考](https://www.linkpi.cn/) · [参考](https://www.vulncheck.com/advisories/linkpi-enc1-builds-20260731-through-20260930-unauthenticated-os-command-injection-via-upgrade-php)

### CVE-2026-136824
[CVE-2026-136824](https://nvd.nist.gov/vuln/detail/CVE-2026-136824) | P1 重点关注 | Web中间件 | CVSS 9.8 | EPSS 0.4% | 披露 2026-12-16 | 入库 2026-12-19
复现: 值得
参考: [参考](https://lists.apache.org/thread.html/9h2rs79qtfkqwj4sbxw5fph06rq7wljq) · [参考](http://www.openwall.com/lists/oss-security/2026/12/15/38)

### CVE-2026-136456
[CVE-2026-136456](https://nvd.nist.gov/vuln/detail/CVE-2026-136456) | P1 重点关注 | CVSS 9.8 | EPSS 0.5% | 披露 2026-12-17 | 入库 2026-12-19
复现: 值得
参考: [参考](https://github.com/apache/pinot/pull/20370) · [参考](https://lists.apache.org/thread/mtnd0bzpq2r2qkfx05n6r78m59r0xgst)

### CVE-2026-138351
[CVE-2026-138351](https://nvd.nist.gov/vuln/detail/CVE-2026-138351) | P1 重点关注 | CVSS 9.8 | EPSS 0.4% | 披露 2026-12-17 | 入库 2026-12-19
复现: 值得
参考: [参考](https://github.com/apache/pinot/pull/20372) · [参考](https://lists.apache.org/thread/rltx4vbsdkop7f16zhnoy6x78o490zrf)

### CVE-2026-119786
[CVE-2026-119786](https://nvd.nist.gov/vuln/detail/CVE-2026-119786) | P1 重点关注 | 容器/虚拟化 | CVSS 9.8 | EPSS 0.4% | 披露 2026-12-16 | 入库 2026-12-19
复现: 值得
参考: [参考](https://xenbits.xenproject.org/xsa/advisory-537.html) · [参考](http://www.openwall.com/lists/oss-security/2026/12/15/10) · [参考](http://xenbits.xen.org/xsa/advisory-537.html)

### CVE-2026-145774
[CVE-2026-145774](https://nvd.nist.gov/vuln/detail/CVE-2026-145774) | P1 重点关注 | CVSS 9.8 | EPSS 0.2% | 披露 2026-12-17 | 入库 2026-12-19
复现: 值得
参考: [参考](https://lists.apache.org/thread.html/7o6skkx9zto3jdtofrtns0qkwd8yoq99)

### CVE-2026-150834
[CVE-2026-150834](https://nvd.nist.gov/vuln/detail/CVE-2026-150834) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-18 | 入库 2026-12-19
复现: 值得
参考: [参考](https://patchstack.com/database/wordpress/plugin/social-icons-widget-by-wpzoom/vulnerability/wordpress-social-icons-widget-block-by-wpzoom-plugin-5-0-5-php-object-injection-vulnerability?_s_id=cve)

### CVE-2026-154140
[CVE-2026-154140](https://nvd.nist.gov/vuln/detail/CVE-2026-154140) | P1 重点关注 | Web中间件 | CVSS 9.8 | 披露 2026-12-16 | 入库 2026-12-16
复现: 值得
参考: [参考](https://github.com/qwq-nm/CVE/tree/main/CVE19) · [参考](https://vuldb.com/cve/CVE-2026-154140) · [参考](https://vuldb.com/submit/1129705)

### CVE-2026-133315
[CVE-2026-133315](https://nvd.nist.gov/vuln/detail/CVE-2026-133315) | P1 重点关注 | ERP/业务系统 | CVSS 9.8 | 披露 2026-12-15 | 入库 2026-12-15
复现: 值得
参考: [参考](https://github.com/NVIDIA/product-security/tree/main/2026/5949) · [参考](https://nvd.nist.gov/vuln/detail/CVE-2026-133315) · [参考](https://www.cve.org/CVERecord?id=CVE-2026-133315)

### CVE-2026-129701
[CVE-2026-129701](https://nvd.nist.gov/vuln/detail/CVE-2026-129701) | P1 重点关注 | Web框架 | CVSS 9.8 | EPSS 1.0% | 披露 2026-12-15 | 入库 2026-12-18
复现: 值得
参考: [参考](https://lists.apache.org/thread.html/zp06lyrqodptzl94x7gpo95x13yhhv40) · [参考](http://www.openwall.com/lists/oss-security/2026/12/15/24)

### CVE-2026-149857
[CVE-2026-149857](https://nvd.nist.gov/vuln/detail/CVE-2026-149857) | P1 重点关注 | CVSS 9.8 | EPSS 0.8% | 披露 2026-12-15 | 入库 2026-12-18
复现: 值得
参考: [参考](https://metacpan.org/release/JDEGUEST/Cookie-v0.5.0/changes)

### CVE-2022-51036
[CVE-2022-51036](https://nvd.nist.gov/vuln/detail/CVE-2022-51036) | P1 重点关注 | OA/协同办公 | CVSS 9.8 | 披露 2026-12-17 | 入库 2026-12-18
复现: 值得
参考: [参考](https://github.com/projectdiscovery/nuclei-templates/blob/be847910f632b6231774b2c010950cf5e15cdde6/http/vulnerabilities/landray/landray-oa-treexml-rce.yaml) · [参考](https://github.com/tangxiaofeng7/Landray-OA-Treexml-Rce) · [参考](https://www.landray.com.cn/)

### CVE-2026-146667
[CVE-2026-146667](https://nvd.nist.gov/vuln/detail/CVE-2026-146667) | P1 重点关注 | 安全设备 | CVSS 9.8 | EPSS 0.3% | 披露 2026-12-09 | 入库 2026-12-18
复现: 值得
参考: [参考](https://devolutions.net/security/advisories/DEVO-2026-0049/)

### CVE-2026-145401
[CVE-2026-145401](https://nvd.nist.gov/vuln/detail/CVE-2026-145401) | P1 重点关注 | 操作系统 | CVSS 9.8 | EPSS 0.4% | 披露 2026-12-14 | 入库 2026-12-18
复现: 值得
参考: [参考](https://support.apple.com/en-us/150141) · [参考](https://support.apple.com/en-us/150143) · [参考](https://support.apple.com/en-us/150146)

### CVE-2026-132541
[CVE-2026-132541](https://nvd.nist.gov/vuln/detail/CVE-2026-132541) | P1 重点关注 | 操作系统 | CVSS 9.8 | EPSS 0.3% | 披露 2026-12-14 | 入库 2026-12-18
复现: 值得
参考: [参考](https://support.apple.com/en-us/150141) · [参考](https://support.apple.com/en-us/150142) · [参考](https://support.apple.com/en-us/150148)

### CVE-2026-145436
[CVE-2026-145436](https://nvd.nist.gov/vuln/detail/CVE-2026-145436) | P1 重点关注 | 操作系统 | CVSS 9.8 | EPSS 0.3% | 披露 2026-12-14 | 入库 2026-12-18
复现: 值得
参考: [参考](https://support.apple.com/en-us/150141) · [参考](https://support.apple.com/en-us/150143) · [参考](https://support.apple.com/en-us/150146)

### CVE-2026-151127
[CVE-2026-151127](https://nvd.nist.gov/vuln/detail/CVE-2026-151127) | P1 重点关注 | CVSS 9.8 | EPSS 0.3% | 披露 2026-12-16 | 入库 2026-12-18
复现: 值得
参考: [参考](https://github.com/perl-net-saml2/perl-Net-SAML2/commit/e28e9e588d3e72e5bd627c4f741b0c1ffbab14bc.patch) · [参考](https://metacpan.org/release/TIMLEGGE/Net-SAML2-0.90/changes) · [参考](http://www.openwall.com/lists/oss-security/2026/12/16/1)

### CVE-2026-138673
[CVE-2026-138673](https://nvd.nist.gov/vuln/detail/CVE-2026-138673) | P1 重点关注 | CMS | CVSS 9.8 | 披露 2026-12-18 | 入库 2026-12-18
复现: 值得
参考: [参考](https://siberguvenlik.gov.tr/guvenlik-bildirimleri/detay/tr-26-1782)

### CVE-2026-135902
[CVE-2026-135902](https://nvd.nist.gov/vuln/detail/CVE-2026-135902) | P1 重点关注 | Web中间件 | CVSS 9.8 | EPSS 0.4% | 披露 2026-12-15 | 入库 2026-12-17
复现: 值得
参考: [参考](https://lists.apache.org/thread.html/towho7hhzlo7r3k758jt3cdvwm1h4r7p) · [参考](http://www.openwall.com/lists/oss-security/2026/12/15/35)

### CVE-2026-136989
[CVE-2026-136989](https://nvd.nist.gov/vuln/detail/CVE-2026-136989) | P1 重点关注 | Web中间件 | CVSS 9.8 | EPSS 0.4% | 披露 2026-12-15 | 入库 2026-12-17
复现: 值得
参考: [参考](https://lists.apache.org/thread.html/gwthv2l8fj3k6d47nxyyqvpsscstxhch) · [参考](http://www.openwall.com/lists/oss-security/2026/12/15/39)

### CVE-2026-94232
[CVE-2026-94232](https://nvd.nist.gov/vuln/detail/CVE-2026-94232) | P1 重点关注 | Web中间件 | CVSS 9.8 | EPSS 0.3% | 披露 2026-12-15 | 入库 2026-12-17
复现: 值得
参考: [参考](https://lists.apache.org/thread.html/w09fr7bl10hbmd08x0vw5xhvcn3y5khg)

### CVE-2026-138046
[CVE-2026-138046](https://nvd.nist.gov/vuln/detail/CVE-2026-138046) | P1 重点关注 | 开发库/依赖 | CVSS 9.8 | EPSS 0.5% | 披露 2026-12-15 | 入库 2026-12-17
复现: 值得
参考: [参考](https://lists.apache.org/thread.html/rmkwp7pmbqxsl9ocp031g36c4f2ktnvw) · [参考](http://www.openwall.com/lists/oss-security/2026/12/15/43)

### CVE-2026-136767
[CVE-2026-136767](https://nvd.nist.gov/vuln/detail/CVE-2026-136767) | P1 重点关注 | 开发库/依赖 | CVSS 9.8 | EPSS 0.4% | 披露 2026-12-15 | 入库 2026-12-17
复现: 值得
参考: [参考](https://lists.apache.org/thread.html/wdnj1fkyhhsocj5y1723xfskk0o39qyo) · [参考](http://www.openwall.com/lists/oss-security/2026/12/15/37)

### CVE-2026-105940
[CVE-2026-105940](https://nvd.nist.gov/vuln/detail/CVE-2026-105940) | P1 重点关注 | CVSS 9.8 | EPSS 0.7% | 披露 2026-12-14 | 入库 2026-12-17
复现: 值得
参考: [参考](https://lists.apache.org/thread.html/smkswd6pzvlx0vz8n9vk7ybzv1qv3pof) · [参考](http://www.openwall.com/lists/oss-security/2026/12/11/35)

### CVE-2026-132152
[CVE-2026-132152](https://nvd.nist.gov/vuln/detail/CVE-2026-132152) | P1 重点关注 | CVSS 9.8 | EPSS 2.0% | 披露 2026-12-08 | 入库 2026-12-16
有PoC
复现: 值得
PoC: [Exploit-Index rileytheriault/smartos-vulnerabilities(未验证)(仅README)](https://github.com/rileytheriault/smartos-vulnerabilities)
参考: [参考](https://github.com/rileytheriault/smartos-vulnerabilities) · [参考](https://kb.cert.org/vuls/id/690630) · [参考](https://github.com/rileytheriault/smartos-vulnerabilities/tree/main/poc-scripts/CVE-2026-132152)

### CVE-2026-151994
[CVE-2026-151994](https://nvd.nist.gov/vuln/detail/CVE-2026-151994) | P1 重点关注 | 网络设备 | CVSS 9.8 | 披露 2026-12-15 | 入库 2026-12-15
复现: 值得
参考: [参考](https://gist.github.com/ReKon64/a1b778fefc386da5bafe82009ea8ccf5) · [参考](https://vuldb.com/cve/CVE-2026-151994) · [参考](https://vuldb.com/submit/1126948)

### CVE-2026-145393
[CVE-2026-145393](https://nvd.nist.gov/vuln/detail/CVE-2026-145393) | P1 重点关注 | 操作系统 | CVSS 9.8 | EPSS 0.9% | 披露 2026-12-14 | 入库 2026-12-15
复现: 值得
影响: Apple(产品与版本待 NVD/厂商补充)
参考: [参考](https://support.apple.com/en-us/150143) · [参考](https://support.apple.com/en-us/150144) · [参考](https://support.apple.com/en-us/150145)

### MSQUIC释放后重用远程RCE
[CVE-2026-135352](https://nvd.nist.gov/vuln/detail/CVE-2026-135352) | P1 重点关注 | 开发库/依赖 | CVSS 9.8 | EPSS 2.5% | 披露 2026-12-11 | 入库 2026-12-12
开源,可源码审计复现
未授权攻击者经网络发送恶意QUIC报文，触发释放后重用，可执行代码。
复现: 值得 — 向QUIC服务发送构造报文触发UAF · 影响面: 开发库依赖，网络栈组件
处置: 升级microsoft.native.quic到2.5.14
影响: nuget:microsoft.native.quic.msquic.schannel < 2.5.14(修复: 2.5.14); nuget:microsoft.native.quic.msquic.openssl < 2.5.14(修复: 2.5.14)

### .NET QUIC路径更新释放后重用
[GHSA-xgmw-vgg5-rr4v](https://github.com/advisories/GHSA-xgmw-vgg5-rr4v) | P0 立即处置 | ERP/业务系统 | CVSS 9.8 | 披露 2026-12-11 | 入库 2026-12-12
开源,可源码审计复现
远程攻击者构造QUIC路径更新触发接收路径引用计数错误，造成内存破坏，可能导致代码执行
复现: 值得 — 需服务端启用QUIC，发送构造的路径更新帧触发引用计数UAF · 影响面: 通用运行时库，Windows全线受影响
处置: 升级.NET 10.0.16运行时；无法升级时禁用QUIC/HTTP3
影响: nuget:Microsoft.NETCore.App.Runtime.win-arm64 >= 10.0.0, <= 10.0.15(修复: 10.0.16); nuget:Microsoft.NETCore.App.Runtime.win-x64 >= 10.0.0, <= 10.0.15(修复: 10.0.16)

### Letta默认PostgreSQL凭据暴露
[CVE-2026-150649](https://nvd.nist.gov/vuln/detail/CVE-2026-150649) | P1 重点关注 | 数据库 | CVSS 9.8 | 披露 2026-12-12 | 入库 2026-12-12
有PoC
未认证者用letta/letta默认口令登录暴露的5432，读写全部租户数据并可执行系统命令
复现: 值得 — 直连5432以letta/letta登录，再用COPY FROM PROGRAM执行命令 · 影响面: 自建Letta环境，数据库常暴露公网
处置: 修改默认数据库口令，禁止将5432暴露公网
PoC: [hashgraph-online/letta-150649-default-database 0★(仅README)](https://github.com/hashgraph-online/letta-150649-default-database)
参考: [参考](https://github.com/letta-ai/letta/blob/1131535716e8a31c9a437f8695e25ac98f203a24/compose.yaml#L17) · [参考](https://www.lasso.security/vulnerability-database/cve-2026-77936) · [参考](https://www.vulncheck.com/advisories/letta-through-0.16.8-default-postgresql-superuser-credentials-exposed-via-compose-yaml)

### Fortinet管理设备OFTP SSRF
[CVE-2026-126260](https://nvd.nist.gov/vuln/detail/CVE-2026-126260) | P0 立即处置 | 边界设备/VPN | CVSS 9.8 | 披露 2026-12-08 | 入库 2026-12-09
PoC 源码可用
可触达OFTP端口的攻击者发送特制报文，触发服务端请求伪造，可能横向访问内网。
复现: 值得 — 入口OFTP端口，构造特制OFTP报文触发服务端请求。 · 影响面: Fortinet管理设备，内网高价值节点
处置: 升级FortiManager/FortiAnalyzer；限制OFTP端口访问。
影响: Fortinet(产品与版本待 NVD/厂商补充)
PoC: [foxcornlab/fortinet-scanner 0★(有源码)](https://github.com/foxcornlab/fortinet-scanner)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-274)

### Windows OpenSSH栈溢出RCE
[CVE-2026-125570](https://nvd.nist.gov/vuln/detail/CVE-2026-125570) | P1 重点关注 | 操作系统 | CVSS 9.8 | 披露 2026-12-08 | 入库 2026-12-09
未授权攻击者经网络向OpenSSH for Windows发送恶意数据，触发栈溢出并执行代码。
复现: 值得 — 入口SSH服务，发送构造网络包触发栈溢出；需服务可达。 · 影响面: Windows SSH服务，暴露主机风险
处置: 升级至微软修复版本；限制SSH服务暴露面并监控异常连接。
影响: Microsoft(产品与版本待 NVD/厂商补充)
参考: [参考](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-125570)

### AVideo未授权排序参数SQL注入
[CVE-2026-145040](https://nvd.nist.gov/vuln/detail/CVE-2026-145040) | P1 重点关注 | CVSS 9.8 | 披露 2026-12-04 | 入库 2026-12-05
未认证攻击者向公开视频列表排序参数注入,盲注窃取密码重置令牌后接管任意账号含管理员
复现: 值得 — 未授权访问公开视频列表接口,向ORDER BY排序参数注入盲注payload · 影响面: 视频站点Web前台,暴露公网
处置: 升级到 29.9.0 及以上版本
参考: [参考](https://github.com/WWBN/AVideo/security/advisories/GHSA-p26w-9mq2-6cf7) · [参考](https://www.vulncheck.com/advisories/wwbn-avideo-before-29.9.0-unauthenticated-blind-sql-injection-via-video-list-sort)

### Zimbra OnlyOffice令牌越权
[CVE-2026-93646](https://nvd.nist.gov/vuln/detail/CVE-2026-93646) | P1 重点关注 | OA/协同办公 | CVSS 9.8 | 披露 2026-12-03 | 入库 2026-12-03
持编辑会话JWT者可授权任意DocBuilder脚本，公开Briefcase文档可被未认证者取令牌
复现: 值得 — 需公开Briefcase文档或普通用户文档获编辑令牌，换绑任意脚本 · 影响面: 邮件协作系统，常直接暴露公网
处置: 升级Zimbra修复版本，不需要时禁用OnlyOffice集成
参考: [参考](https://github.com/jburgess-r7/zimbra-vulnerability-tracker) · [参考](https://rapid7.com/blog/post/ve-calendar-forgery-and-stored-xss-in-zimbra-part-2)

### 科达凤凰监控平台任意文件上传
[CVE-2023-54425](https://nvd.nist.gov/vuln/detail/CVE-2023-54425) | P1 重点关注 | CVSS 9.8 | 披露 2026-11-30 | 入库 2026-12-01
未授权攻击者向upload_fcgi上传构造文件，可写出上传目录并在Web路径执行代码
复现: 值得 — 未授权POST /pmc-bin/upload_fcgi，构造filename穿越写入Web目录 · 影响面: 视频监控流媒体服务器，常暴露公网
处置: 暂无明确修复信息，限制/pmc-bin/upload_fcgi对外访问并监控上传目录
参考: [参考](https://mp.weixin.qq.com/s/QpM0p82W49mz5rAmLMUM1Q) · [参考](https://www.kedacom.com/cn/) · [参考](https://www.lsgx.com.cn/info/tzgg_info/8908.html)

### CODESYS 运行时未授权越界写RCE
[CVE-2026-127148](https://nvd.nist.gov/vuln/detail/CVE-2026-127148) | P1 重点关注 | CVSS 9.8 | 披露 2026-11-30 | 入库 2026-11-30
未认证远程攻击者向在线服务端口发送特制报文触发越界写,可在目标设备执行任意代码
复现: 值得 — 未授权访问在线服务端口,向CmpChannelMgr发送畸形长度报文触发越界写 · 影响面: 工业PLC运行时,OT网络核心组件
处置: 升级CODESYS Control至已修复版本;隔离控制网并限制在线服务端口
参考: [参考](https://www.certvde.com/en/advisories/VDE-2026-169/)

### RealVNC UDP越界写入未认证RCE
[CVE-2026-137738](https://nvd.nist.gov/vuln/detail/CVE-2026-137738) | P1 重点关注 | CVSS 9.8 | 披露 2026-11-27 | 入库 2026-11-27
未认证攻击者经UDP连接触发越界写入，可远程执行代码或造成拒绝服务
复现: 值得 — 向RealVNC服务UDP端口发送畸形连接数据包触发越界写入 · 影响面: 远程桌面服务端，常暴露网络
处置: 升级至 7.19.1 及以上；无需UDP连接时禁用该模式
参考: [参考](https://help.realvnc.com/hc/en-us/articles/40824627217949-Security-Advisory-UDP-based-connection-vulnerability) · [参考](https://wakefield.co/research)

### CVE-2026-124445
[CVE-2026-124445](https://nvd.nist.gov/vuln/detail/CVE-2026-124445) | P1 重点关注 | CVSS 9.8 | EPSS 0.5% | 披露 2026-11-08 | 入库 2026-11-24
PoC 源码可用
复现: 值得
影响: open-emr openemr >=7.0.1 <8.4.0
PoC: [Exploit-Index openemr/openemr(未验证)(有源码)](https://github.com/openemr/openemr) · [NVD exploit 引用](https://github.com/openemr/openemr/security/advisories/GHSA-xg3m-9pfq-c8r6)
参考: [参考](https://www.vulncheck.com/advisories/openemr-7.0.1-before-8.4.0-onetimeauth-token-replay-and-pin-brute-force)

### BIG-IP栈溢出可致DoS或RCE
[CVE-2026-116953](https://nvd.nist.gov/vuln/detail/CVE-2026-116953) | P0 立即处置 | 开发库/依赖 | CVSS 9.8 | 披露 2026-11-18 | 入库 2026-11-18
未认证远程攻击者可向BIG-IP发送特制请求触发栈溢出，导致DoS并可能执行代码
复现: 值得 — 入口为BIG-IP对外服务，发送特制请求触发栈溢出 · 影响面: 边界负载设备，常暴露公网
处置: 立即升级BIG-IP至F5修复版本，按公告加固
影响: F5(产品与版本待 NVD/厂商补充)
参考: [参考](https://my.f5.com/manage/s/article/K000163941)

### ActiveStorage任意文件读写
[CVE-2026-122006](https://nvd.nist.gov/vuln/detail/CVE-2026-122006) | P1 重点关注 | Web框架 | CVSS 9.8 | EPSS 0.7% | 披露 2026-11-12 | 入库 2026-11-13
PoC 源码可用
未授权攻击者经附件处理链路借ImageMagick在服务端任意写文件，并可读取应用可读文件。
复现: 值得 — 提交触发附件处理的请求，经ImageMagick写入恶意文件，需应用处理附件。 · 影响面: Rails Web应用附件处理，公网可达
处置: 升级到8.1.4.1或8.0.5.2；限制ImageMagick处理不可信附件。
影响: rubygems:activestorage >= 8.1.0.beta1, < 8.1.4.1(修复: 8.1.4.1); rubygems:activestorage < 8.0.5.2(修复: 8.0.5.2)
PoC: [charlie-goldenowl/cve-2026-122006-check 0★(有源码)](https://github.com/charlie-goldenowl/cve-2026-122006-check)

### Rucio挑战令牌认证绕过
[CVE-2026-100397](https://nvd.nist.gov/vuln/detail/CVE-2026-100397) | P1 重点关注 | CVSS 9.8 | 披露 2026-11-13 | 入库 2026-11-13
开源,可源码审计复现
未授权攻击者伪造账号请求头获取任意账号（含管理员）挑战令牌，进而通过API认证。
复现: 值得 — 未授权调用挑战令牌接口，伪造账号相关请求头取得管理员令牌后调用API。 · 影响面: 科研数据管理平台API，内网服务
处置: 升级到35.9.1或38.6.1，并校验挑战令牌请求来源。
影响: pip:rucio >= 1.14.0.post1, < 35.9.1(修复: 35.9.1); pip:rucio >= 36.0.0rc1, < 38.6.1(修复: 38.6.1)

### Fortinet管理组件SQL注入未授权
[CVE-2026-126262](https://nvd.nist.gov/vuln/detail/CVE-2026-126262) | P0 立即处置 | 边界设备/VPN | CVSS 9.8 | 披露 2026-11-11 | 入库 2026-11-11
未授权攻击者可经特制请求触发FortiAnalyzer/FortiManager SQL注入，执行数据库命令。
复现: 值得 — 未授权请求触发SQL注入；关注FortiAnalyzer/Manager管理接口 · 影响面: 安全管理和分析设备，常内网暴露
处置: 升级FortiAnalyzer/FortiManager至厂商修复版
影响: Fortinet(产品与版本待 NVD/厂商补充)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-276)

### CVE-2026-96760
[CVE-2026-96760](https://nvd.nist.gov/vuln/detail/CVE-2026-96760) | P1 重点关注 | CVSS 9.8 | EPSS 0.4% | 披露 2026-09-28 | 入库 2026-11-12
PoC 源码可用
复现: 值得
PoC: [Exploit-Index advisories/GHSA-6v38-4h7w-rj9h(未验证)](https://github.com/advisories/GHSA-6v38-4h7w-rj9h) · [Exploit-Index uziii2208/CVE-2026-96760(未验证)(有源码)](https://github.com/uziii2208/CVE-2026-96760)
参考: [参考](https://github.com/authlib/authlib) · [参考](https://kb.cert.org/vuls/id/762428) · [参考](https://www.kb.cert.org/vuls/id/762428)

### FortiOS HA缺失认证可超级管理员执行
[CVE-2026-126259](https://nvd.nist.gov/vuln/detail/CVE-2026-126259) | P0 立即处置 | 边界设备/VPN | CVSS 9.8 | 披露 2026-11-11 | 入库 2026-11-12
未授权攻击者在HA FGSP或自动扩展场景发送特制HA包，以超级管理员执行命令。
复现: 值得 — 需启用HA FGSP+standalone-config-sync或自动扩展；发HA包 · 影响面: 防火墙边界与云自动扩展环境
处置: 升级FortiOS修复版本；禁用非必要HA FGSP/自动扩展
影响: Fortinet(产品与版本待 NVD/厂商补充)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-273)

### Ivanti EPM核心SQL注入RCE
[CVE-2026-121653](https://nvd.nist.gov/vuln/detail/CVE-2026-121653) | P1 重点关注 | 边界设备/VPN | CVSS 9.8 | 披露 2026-11-10 | 入库 2026-11-11
未授权远程攻击者向EPM核心SQL参数注入语句，进而以服务权限执行代码。
复现: 值得 — 未授权访问EPM核心SQL参数，注入后执行系统命令 · 影响面: 内网终端管理服务器，控制面高价值
处置: 升级至2024 SU8；限制EPM管理端口暴露面
影响: Ivanti(产品与版本待 NVD/厂商补充)
参考: [参考](https://hub.ivanti.com/s/article/Security-Advisory-Ivanti-Endpoint-Manager-EPM-November-2026?language=en_US)

### Red Hat Quay未授权签名密钥注入
[CVE-2026-123710](https://nvd.nist.gov/vuln/detail/CVE-2026-123710) | P1 重点关注 | 操作系统 | CVSS 9.8 | 披露 2026-11-11 | 入库 2026-11-11
未认证攻击者可借匿名令牌向密钥轮换端点注入自有签名密钥，读写私有镜像并替换标签
复现: 值得 — 获取可控audience匿名令牌，调用服务密钥轮换端点安装自有签名密钥 · 影响面: 容器镜像仓库，私有镜像泄露
处置: 升级Red Hat Quay修复版本；限制密钥轮换端点并轮换签名密钥
影响: Red Hat(产品与版本待 NVD/厂商补充)
参考: [参考](https://access.redhat.com/security/cve/CVE-2026-123710) · [参考](https://bugzilla.redhat.com/show_bug.cgi?id=2568072)

### Jpom查询条件注入认证绕过致RCE
[CVE-2026-120201](https://nvd.nist.gov/vuln/detail/CVE-2026-120201) | P1 重点关注 | CVSS 9.8 | EPSS 2.2% | 披露 2026-10-31 | 入库 2026-11-10
有PoC
未认证者向JPOM-USER-TOKEN头注入'is not null'绕过认证取得超管权限，再经脚本功能执行命令。
复现: 值得 — JPOM-USER-TOKEN头填is not null提权后调脚本接口执行 · 影响面: 内网运维平台,常暴露公网
处置: 升级至2.11.13，并排查异常超管登录与脚本执行
影响: dromara jpom >=2.10.0 <2.11.13
PoC: [NVD exploit 引用](https://github.com/dromara/Jpom/issues/121)
参考: [参考](https://github.com/dromara/Jpom) · [参考](https://github.com/dromara/Jpom/blob/v2.11.12/modules/server/src/main/java/org/dromara/jpom/common/interceptor/LoginInterceptor.java#L146) · [参考](https://www.vulncheck.com/advisories/jpom-2.10.0-through-2.11.12-authentication-bypass-via-jpom-user-token-header)

### DIR-878 路由器堆溢出远程代码执行
[CVE-2026-124560](https://nvd.nist.gov/vuln/detail/CVE-2026-124560) | P1 重点关注 | 网络设备 | CVSS 9.8 | 披露 2026-11-09 | 入库 2026-11-09
有PoC
远程攻击者向设备发送特制数据包触发堆溢出，可能以高权限在设备上执行任意代码。
复现: 值得 — 向路由器监听服务发送超长或畸形数据包触发堆溢出，需网络可达 · 影响面: SOHO 路由器，常暴露于公网边界
处置: 该型号已停止支持，建议替换设备并禁止管理面暴露公网
PoC: [Exploit-Index Zimo-666/DIR-878-cves(未验证)](https://github.com/Zimo-666/DIR-878-cves)
参考: [参考](https://github.com/Zimo-666/DIR-878-cves/tree/main/01-captcha-uid-heap-overflow) · [参考](https://vuldb.com/cve/CVE-2026-124560) · [参考](https://vuldb.com/submit/1035616)

### API Connect租户越权操作
[CVE-2026-17362](https://nvd.nist.gov/vuln/detail/CVE-2026-17362) | P1 重点关注 | CVSS 9.8 | EPSS 0.6% | 披露 2026-11-07 | 入库 2026-11-07
远程攻击者可利用缺失授权直接创建、修改或删除租户，破坏多租户隔离。
复现: 值得 — 直接调用租户管理接口执行创建/修改/删除操作 · 影响面: 多租户管理面，影响租户隔离
处置: 升级至厂商修复版本；临时限制租户管理接口
参考: [参考](https://www.ibm.com/support/pages/node/7295635)

### API Connect客户端认证欺骗
[CVE-2026-17278](https://nvd.nist.gov/vuln/detail/CVE-2026-17278) | P1 重点关注 | ERP/业务系统 | CVSS 9.8 | EPSS 0.7% | 披露 2026-11-07 | 入库 2026-11-07
远程攻击者可伪造客户端身份通过认证，访问API目录与运行时敏感配置。
复现: 值得 — 伪造客户端身份信息访问敏感配置接口 · 影响面: API目录与运行时配置面
处置: 升级至厂商修复版本；限制敏感配置接口访问
参考: [参考](https://www.ibm.com/support/pages/node/7295635)

### API Connect路径遍历RCE
[CVE-2026-17340](https://nvd.nist.gov/vuln/detail/CVE-2026-17340) | P0 立即处置 | CVSS 9.8 | EPSS 0.9% | 披露 2026-11-07 | 入库 2026-11-07
远程攻击者可经路径遍历读取任意文件，并进一步执行代码控制服务。
复现: 值得 — 经文件读取接口传入../路径参数，需可达服务 · 影响面: API网关文件接口，暴露服务面
处置: 立即升级至厂商修复版本；限制文件接口访问
参考: [参考](https://www.ibm.com/support/pages/node/7295635)

### API Connect硬编码凭据
[CVE-2026-17360](https://nvd.nist.gov/vuln/detail/CVE-2026-17360) | P0 立即处置 | CVSS 9.8 | EPSS 0.6% | 披露 2026-11-07 | 入库 2026-11-07
远程攻击者可利用产品内置硬编码凭据登录，获取完整管理员控制权。
复现: 值得 — 利用内置硬编码凭据登录管理接口 · 影响面: API管理平台，管理员入口
处置: 升级至修复版本；更换默认凭据并限制管理面
参考: [参考](https://www.ibm.com/support/pages/node/7295635)

### API Connect命令注入RCE
[CVE-2026-17408](https://nvd.nist.gov/vuln/detail/CVE-2026-17408) | P0 立即处置 | CVSS 9.8 | EPSS 0.9% | 披露 2026-11-07 | 入库 2026-11-07
远程攻击者可经API Connect接口注入系统命令，执行任意代码并控制服务。
复现: 值得 — 经API Connect远程接口注入OS命令参数，需可达服务 · 影响面: API网关，常暴露于公网
处置: 立即升级至厂商修复版本；限制管理面公网访问
参考: [参考](https://www.ibm.com/support/pages/node/7295635) · [参考](https://www.ibm.com/support/pages/node/7295637)

### BTCPay未授权读取LND凭据
[CVE-2026-119757](https://nvd.nist.gov/vuln/detail/CVE-2026-119757) | P1 重点关注 | ERP/业务系统 | CVSS 9.8 | 披露 2026-11-05 | 入库 2026-11-06
未认证远程攻击者可读取LND节点.macaroon凭据文件，接管闪电节点并盗取资金。
复现: 值得 — 未授权请求文件读取接口获取.macaroon，需2.4.2以下版本 · 影响面: 自托管比特币支付服务器，常暴露公网
处置: 升级到2.4.2；限制凭据目录访问并隔离节点
参考: [参考](https://blog.btcpayserver.org/security-advisory-btcpay-server-2-4-2/) · [参考](https://www.binance.com/en/square/post/384812445203404) · [参考](https://www.vulncheck.com/advisories/btcpay-server-lnd-macaroon-credential-file-disclosure)

### Apache OFBiz匿名请求加载恶意widget致RCE
[CVE-2026-83542](https://nvd.nist.gov/vuln/detail/CVE-2026-83542) | P1 重点关注 | CVSS 9.8 | 披露 2026-11-05 | 入库 2026-11-06
未认证攻击者先multipart上传恶意widget XML，再用匿名JSON请求覆盖mainDecoratorLocation，触发加载并执行代码
复现: 值得 — 先上传恶意widget XML，再用匿名JSON覆盖mainDecoratorLocation加载 · 影响面: 公网ERP应用，未认证RCE风险高
处置: 升级至24.09.08；临时限制上传与匿名JSON路由
影响: Apache(产品与版本待 NVD/厂商补充)
参考: [参考](https://lists.apache.org/thread.html/7b2syzksp7klt9fvhdg0olldvs2g83lz)

### Craft CMS 未认证SQL注入
[CVE-2026-123488](https://nvd.nist.gov/vuln/detail/CVE-2026-123488) | P1 重点关注 | CMS | CVSS 9.8 | 披露 2026-11-06 | 入库 2026-11-06
未认证攻击者向element搜索端点注入attribute参数，可读取或篡改数据库，叠加语句还可能命令执行。
复现: 值得 — 未授权请求element搜索端点，篡改attribute参数注入 · 影响面: 对外CMS站点，常暴露公网
处置: 升级至4.18.9或5.11.2，或临时下线搜索接口
参考: [参考](https://github.com/craftcms/cms/security/advisories/GHSA-qcvp-ggx3-97r6) · [参考](https://www.vulncheck.com/advisories/craft-cms-4.0.0-before-4.18.9-sql-injection-via-element-search-endpoint)

### Babelfish TDS堆溢出致RCE
[CVE-2026-119923](https://nvd.nist.gov/vuln/detail/CVE-2026-119923) | P1 重点关注 | 数据库 | CVSS 9.8 | 披露 2026-11-06 | 入库 2026-11-06
未认证攻击者向TDS端口发送畸形prelogin包触发堆溢出，可以数据库进程用户身份执行任意系统命令。
复现: 值得 — 未认证向TDS端口发送畸形prelogin包，构造长度字段溢出 · 影响面: 数据库TDS端口，常暴露内网或公网
处置: 升级Babelfish/Aurora PostgreSQL至修复版本，限制TDS暴露
参考: [参考](https://aws.amazon.com/security/security-bulletins/2026-166-aws/) · [参考](https://github.com/babelfish-for-postgresql/babelfish-for-postgresql/releases/tag/BABEL_4_10_0__PG_16_14) · [参考](https://github.com/babelfish-for-postgresql/babelfish-for-postgresql/releases/tag/BABEL_5_6_0__PG_17_10)

### LMDeploy反序列化未授权RCE
[CVE-2026-119706](https://nvd.nist.gov/vuln/detail/CVE-2026-119706) | P1 重点关注 | CVSS 9.8 | 披露 2026-10-30 | 入库 2026-10-31
未授权攻击者向/update_weights提交恶意pickle，反序列化执行系统命令。
复现: 值得 — 向/update_weights提交base64 pickle触发反序列化 · 影响面: AI推理服务，常暴露内网/公网
处置: 升级修复版本；临时禁用/update_weights或加认证
参考: [参考](https://github.com/InternLM/lmdeploy) · [参考](https://github.com/InternLM/lmdeploy/blob/v0.18.0/lmdeploy/serve/openai/endpoints/management.py#L55-L60) · [参考](https://github.com/InternLM/lmdeploy/blob/v0.18.0/lmdeploy/turbomind/turbomind.py#L345)

### setup接口未授权创建管理员
[CVE-2026-63377](https://nvd.nist.gov/vuln/detail/CVE-2026-63377) | P1 重点关注 | CVSS 9.8 | 披露 2026-10-30 | 入库 2026-10-31
未认证网络攻击者可在合法管理员完成初始化前调用setup接口，抢占创建首个管理员账号
复现: 值得 — 未授权POST /api/auth/setup提交管理员信息抢占首个账号，默认配置可打 · 影响面: 自建管理平台，暴露公网即失陷
处置: 升级至3.0.1-beta及以上，或初始化完成前限制该接口访问
参考: [参考](https://github.com/fctr-id/okta-ai-agent/commit/3b5ccaff8423cdfa6d26f5e133c01b8b71148df4) · [参考](https://github.com/fctr-id/okta-ai-agent/releases/tag/v3.0.1-beta) · [参考](https://github.com/fctr-id/okta-ai-agent/security/advisories/GHSA-536w-42p8-3qv9)

### signalk-server路径遍历窃取密钥
[GHSA-4xm8-rg9h-jhq2](https://github.com/advisories/GHSA-4xm8-rg9h-jhq2) | P1 重点关注 | CVSS 9.8 | 披露 2026-10-30 | 入库 2026-10-31
开源,可源码审计复现
开启readonly时未授权攻击者经路径遍历读取security.json密钥，伪造JWT后可执行命令
复现: 值得 — 未授权遍历notes接口读security.json取secretKey，再伪造JWT调用命令 · 影响面: 船艇/物联网数据网关，常暴露内网
处置: 升级至2.34.0，并同步升级resources-provider至1.5.3
影响: npm:signalk-server >= 2.0.0, < 2.34.0(修复: 2.34.0); npm:@signalk/resources-provider >= 1.0.0, < 1.5.3(修复: 1.5.3)

### Langflow OS命令注入远程RCE
[CVE-2026-104339](https://nvd.nist.gov/vuln/detail/CVE-2026-104339) | P1 重点关注 | CVSS 9.8 | 披露 2026-10-29 | 入库 2026-10-30
远程攻击者可向Langflow组件接口注入系统命令，执行任意代码控制实例
复现: 值得 — 访问Langflow组件/接口，构造参数注入OS命令触发执行 · 影响面: AI应用编排平台，内网/云上暴露
处置: 升级至官方修复版本，限制服务对外访问
参考: [参考](https://www.ibm.com/support/pages/node/7293015)

### mlflow评分器反序列化RCE
[CVE-2026-116692](https://nvd.nist.gov/vuln/detail/CVE-2026-116692) | P1 重点关注 | CVSS 9.8 | 披露 2026-10-27 | 入库 2026-10-28
开源,可源码审计复现
可访问MLflow API者用artifact植入模块，经scorer/invoke触发反序列化远程执行代码
复现: 值得 — 上传恶意模块至artifact，再调scorer/invoke接口 · 影响面: 内网ML平台，常被多团队共享访问
处置: 升级到3.17.0，限制artifact写入与scorer调用权限
影响: pip:mlflow >= 3.12.0rc0, < 3.17.0(修复: 3.17.0)
参考: [参考](https://github.com/mlflow/mlflow/commit/a732443e695c3c677680c54320efc394c81654ab) · [参考](https://github.com/mlflow/mlflow/pull/25906) · [参考](https://github.com/mlflow/mlflow/releases/tag/v3.17.0)

### OpenHands沙箱默认无认证RCE
[CVE-2026-112346](https://nvd.nist.gov/vuln/detail/CVE-2026-112346) | P1 重点关注 | 容器/虚拟化 | CVSS 9.8 | 披露 2026-10-26 | 入库 2026-10-27
DockerWorkspace/Apptainer启动器把沙箱agent绑定0.0.0.0且会话密钥为空，网络可达者未授权下发任务执行代码
复现: 值得 — 默认启动沙箱后直接访问agent HTTP接口下发执行指令；需0.0.0.0可达 · 影响面: AI Agent沙箱服务，容器环境易横向
处置: 升级至 1.52.0 及以上，配置session_api_keys并限定监听地址
参考: [参考](https://github.com/OpenHands/software-agent-sdk/commit/7b66584ff8899144eb4ce679c2811861342af9de) · [参考](https://github.com/OpenHands/software-agent-sdk/pull/5209) · [参考](https://github.com/OpenHands/software-agent-sdk/releases/tag/v1.52.0)

### aj 未授权访问致RCE
[CVE-2026-27975](https://nvd.nist.gov/vuln/detail/CVE-2026-27975) | P1 重点关注 | CVSS 9.8 | EPSS 0.6% | 披露 2026-10-27 | 入库 2026-10-27
开源,可源码审计复现
未授权攻击者可访问服务并执行任意代码，完全控制受影响服务器
复现: 值得 — 未授权访问服务并执行代码，具体入口需审计源码 · 影响面: 开源服务组件，暴露公网易失陷
处置: 升级至2.2.13，限制服务暴露面
影响: pip:aj < 2.2.13(修复: 2.2.13)

### OpenWrt odhcpd预认证栈溢出
[CVE-2026-53921](https://nvd.nist.gov/vuln/detail/CVE-2026-53921) | P1 重点关注 | 网络设备 | CVSS 9.8 | 披露 2026-10-23 | 入库 2026-10-23
PoC 源码可用
同一调用链两处栈溢出，单个未认证UDP包可触发，可致拒绝服务或代码执行
复现: 值得 — 向odhcpd监听的DHCPv6/DHCPv4 UDP端口发构造包 · 影响面: OpenWrt路由，局域网DHCP服务
处置: 升级OpenWrt/odhcpd至修复版；限制UDP服务暴露
PoC: [tc4dy/CVE-2026-53921-PoC-Exploit 6★(有源码)](https://github.com/tc4dy/CVE-2026-53921-PoC-Exploit) · [0xBlackash/CVE-2026-53921 2★(有源码)](https://github.com/0xBlackash/CVE-2026-53921)
参考: [参考](https://github.com/openwrt/odhcpd/commit/0320032ae313452f3c8cb8725c621dd06c36dc03) · [参考](https://github.com/openwrt/odhcpd/commit/03dacc23356b5789842b9d1bba0200fd005e35f3) · [参考](https://github.com/openwrt/odhcpd/commit/2a42d34c3615e2449ca273f673eee7c429d819a9)

### DedeCMS ShowMsg代码注入RCE
[CVE-2021-48016](https://nvd.nist.gov/vuln/detail/CVE-2021-48016) | P1 重点关注 | CMS | CVSS 9.8 | 披露 2026-10-22 | 入库 2026-10-22
未授权攻击者可构造Referer访问flink.php保存接口，注入PHP代码执行任意命令
复现: 值得 — 入口：flink.php?dopost=save；空验证码并构造Referer · 影响面: 公网CMS，常暴露Web入口
处置: 升级至5.8.1-beta之后版本，过滤Referer并限制flink.php访问
参考: [参考](https://github.com/dedecms/DedeCMS/blob/v5.8.1/include/common.func.php) · [参考](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/vulnerabilities/dedecms/dedecms-rce.yaml) · [参考](https://srcincite.io/blog/2021/09/30/chasing-a-dream-pwning-the-biggest-cms-in-china.html)

### FineReport 路径遍历写文件RCE
[CVE-2021-48014](https://nvd.nist.gov/vuln/detail/CVE-2021-48014) | P1 重点关注 | CVSS 9.8 | 披露 2026-10-22 | 入库 2026-10-22
未授权攻击者可向ReportServer的design_save_svg传入遍历filePath，写JSP木马执行命令
复现: 值得 — 未授权POST design_save_svg，filePath遍历写JSP · 影响面: 企业报表服务器，常暴露内网
处置: 升级FineReport至修复版本；限制ReportServer接口并过滤filePath
参考: [参考](https://github.com/NHPT/WebReportV9Exp/blob/main/WebReport_Exp.py) · [参考](https://github.com/PeiQi0/PeiQi-WIKI-Book/blob/main/docs/wiki/oa/%E5%B8%86%E8%BD%AFOA/%E5%B8%86%E8%BD%AF%E6%8A%A5%E8%A1%A8%20V9%20design_save_svg%20%E4%BB%BB%E6%84%8F%E6%96%87%E4%BB%B6%E8%A6%86%E7%9B%96%E6%96%87%E4%BB%B6%E4%B8%8A%E4%BC%A0.md) · [参考](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/vulnerabilities/finereport/fine-report-v9-file-upload.yaml)

### Pillow MPO处理越界写可致崩溃
[CVE-2026-96639](https://nvd.nist.gov/vuln/detail/CVE-2026-96639) | P1 重点关注 | 开发库/依赖 | CVSS 9.8 | EPSS 0.6% | 披露 2026-10-22 | 入库 2026-10-22
开源,可源码审计复现
未认证攻击者上传恶意 MPO 图片，Pillow 处理时触发越界写，导致服务崩溃或潜在代码执行
复现: 值得 — 未授权上传恶意 MPO 至 Pillow 处理接口，触发越界写 · 影响面: 图片处理依赖，服务端上传入口
处置: 升级至 Pillow 13.0.0，限制上传图片格式/大小
影响: pip:Pillow >= 11.0.0, < 13.0.0(修复: 13.0.0)

### WebLogic Core未授权高危
[CVE-2026-91323](https://nvd.nist.gov/vuln/detail/CVE-2026-91323) | P1 重点关注 | Web中间件 | CVSS 9.8 | 披露 2026-10-20 | 入库 2026-10-20
未认证者经HTTP访问WebLogic Core可攻陷服务，CVSS9.8，或致远程控制。
复现: 值得 — 未授权HTTP访问Core组件，具体入口待公告 · 影响面: 公网/内网Web中间件，横向跳板
处置: 升级WebLogic至厂商修复版本；临时限制HTTP访问。
影响: Oracle(产品与版本待 NVD/厂商补充)
参考: [参考](https://www.oracle.com/security-alerts/cpuoct2026.html)

### Letta 默认配置未认证RCE
[CVE-2026-77936](https://nvd.nist.gov/vuln/detail/CVE-2026-77936) | P1 重点关注 | 数据库 | CVSS 9.8 | 披露 2026-10-20 | 入库 2026-10-20
远程攻击者未授权调用 /v1/tools/run 执行任意 Python,并借默认口令 PostgreSQL 执行系统命令
复现: 值得 — 未认证 POST /v1/tools/run 提交工具定义;基于默认 compose 部署 · 影响面: 内网 AI Agent 服务,常与数据库同机暴露
处置: 启用 LETTA_SERVER_SECURE、改默认数据库口令,限制 API/DB 端口暴露并关注官方修复
参考: [参考](https://github.com/letta-ai/letta/blob/1131535716e8a31c9a437f8695e25ac98f203a24/compose.yaml#L17) · [参考](https://github.com/letta-ai/letta/blob/1131535716e8a31c9a437f8695e25ac98f203a24/letta/server/rest_api/app.py#L799) · [参考](https://www.lasso.security/vulnerability-database/cve-2026-77936)

### Mercury默认无令牌致未授权RCE
[CVE-2026-111058](https://nvd.nist.gov/vuln/detail/CVE-2026-111058) | P1 重点关注 | CVSS 9.8 | 披露 2026-10-19 | 入库 2026-10-19
默认无令牌部署下，未授权攻击者可创建Jupyter内核并发送execute_request执行任意Python
复现: 值得 — 未授权创建kernel并发送execute_request执行Python · 影响面: Notebook应用框架，或暴露公网
处置: 升级至3.2.6及以上
参考: [参考](https://github.com/mljar/mercury/commit/73a40ceb0becf057f495a5738ad7f5a5222a53e1) · [参考](https://github.com/mljar/mercury/releases/tag/3.2.6) · [参考](https://github.com/mljar/mercury/security/advisories/GHSA-rv4m-xm3f-3ccq)

### Netcore NR256CN预认证栈溢出
[CVE-2026-111711](https://nvd.nist.gov/vuln/detail/CVE-2026-111711) | P1 重点关注 | OA/协同办公 | CVSS 9.8 | 披露 2026-10-16 | 入库 2026-10-17
未认证攻击者向任意/router/*.cgi发送超长Basic用户名触发栈溢出，可致进程崩溃或执行代码。
复现: 值得 — 请求任意/router/*.cgi并带Basic头，用户名超63字节触发栈溢出 · 影响面: 网络路由器,常暴露于公网边界
处置: 关注厂商补丁；临时限制/router/*.cgi对外访问，避免设备暴露公网
参考: [参考](https://github.com/lukadqq/netcore-router-public-refs/blob/a44d562736b41c944223297e9144d2ad7fa2aff1/2026.10.15-netcore-nr256cn-basic-auth-stack-overflow.md) · [参考](https://www.vulncheck.com/advisories/netcore-nr256cn-through-1.5.140116-pre-auth-stack-overflow-via-boa-user-ok)

### EseeCloud设备硬编码凭据登录
[CVE-2026-107617](https://nvd.nist.gov/vuln/detail/CVE-2026-107617) | P1 重点关注 | CVSS 9.8 | 披露 2026-10-16 | 入库 2026-10-17
攻击者使用内置硬编码凭据即可登录EseeCloud设备，未授权获取摄像头视频与管理权限。
复现: 值得 — 用已知硬编码账号密码连接设备管理端口或登录接口验证 · 影响面: 物联网摄像头,大量暴露公网
处置: 联系厂商升级固件；无法升级时移出公网、限制访问并修改默认口令
参考: [参考](https://eseecloud.app/) · [参考](https://github.com/cisagov/CSAF/blob/develop/csaf_files/OT/white/2026/icsa-26-288-02.json) · [参考](https://www.cisa.gov/news-events/ics-advisories/icsa-26-288-02)

### WeRSS 模板注入未授权RCE
[CVE-2026-111687](https://nvd.nist.gov/vuln/detail/CVE-2026-111687) | P1 重点关注 | CVSS 9.8 | 披露 2026-10-16 | 入库 2026-10-17
未认证攻击者通过GET /rss/{feed_id}的template参数注入表达式，绕过过滤执行系统命令。
复现: 值得 — 未授权 GET /rss/{feed_id}，template 参数注入表达式 · 影响面: 公众号RSS服务,常暴露公网
处置: 升级至 1.5.3 之后版本；暂无补丁前禁止外网访问并过滤 template 参数
参考: [参考](https://github.com/rachelos/we-mp-rss/blob/v1.5.3/apis/rss.py#L185-L198) · [参考](https://github.com/rachelos/we-mp-rss/blob/v1.5.3/core/lax/template_parser.py#L1150-L1166) · [参考](https://hackmd.io/@hieuPenguinnn/werss-rss-template-unauth-ssti-rce)

### CVE-2026-111708
[CVE-2026-111708](https://nvd.nist.gov/vuln/detail/CVE-2026-111708) | P1 重点关注 | CVSS 9.8 | 披露 2026-10-16 | 入库 2026-10-17
复现: 值得
参考: [参考](https://github.com/canove/whaticket-community) · [参考](https://github.com/canove/whaticket-community/blob/cf047955a6f0d07002ed89c67d765c28d06f8d52/backend/src/controllers/UserController.ts#L29-L48) · [参考](https://github.com/canove/whaticket-community/blob/cf047955a6f0d07002ed89c67d765c28d06f8d52/backend/src/services/UserServices/CreateUserService.ts#L23-L65)

### Nutanix Prism 认证绕过
[CVE-2026-84731](https://nvd.nist.gov/vuln/detail/CVE-2026-84731) | P1 重点关注 | CVSS 9.8 | 披露 2026-10-15 | 入库 2026-10-15
未授权远程攻击者通过特制内部管理HTTP头绕过认证，完全访问Prism管理API。
复现: 值得 — 未授权向Prism管理API添加内部管理HTTP头绕过认证 · 影响面: 超融合管理面，控集群虚拟机
处置: 升级修复版本，限制Prism管理接口并校验内部头
参考: [参考](https://download.nutanix.com/alerts/Security_Advisory_0058.pdf) · [参考](https://portal.nutanix.com/page/documents/list?type=software&filterKey=software&filterVal=AOS) · [参考](https://www.nutanix.com/support)

### MSQUIC IPv6包堆溢出远程代码执行
[CVE-2026-105016](https://nvd.nist.gov/vuln/detail/CVE-2026-105016) | P0 立即处置 | 操作系统 | CVSS 9.8 | 披露 2026-10-13 | 入库 2026-10-14
开源,可源码审计复现
未认证攻击者向Windows上.NET服务的HTTP/3路径发送特制IPv6 QUIC包，触发堆溢出实现远程代码执行。
复现: 值得 — 向HTTP/3端口发送构造的IPv6 QUIC包，目标需启用QUIC，无需认证 · 影响面: Windows .NET HTTP/3服务，可能暴露公网
处置: 升级到修复版本2.5.11-ci.159417053并同步更新.NET运行时
影响: nuget:Microsoft.Native.Quic.MsQuic.Schannel = 2.5.11-ci.156755675(修复: 2.5.11-ci.159417053)

### Juniper httpd栈溢出RCE
[CVE-2026-101983](https://nvd.nist.gov/vuln/detail/CVE-2026-101983) | P0 立即处置 | 网络设备 | CVSS 9.8 | 披露 2026-10-14 | 入库 2026-10-14
未认证攻击者访问配置J-Web虚拟域的设备，向httpd发特制请求触发栈溢出，可RCE或DoS。
复现: 值得 — 未授权访问J-Web httpd；需已配置J-Web虚拟域 · 影响面: Junos J-Web管理面，可暴露公网
处置: 升级至厂商修复版本；禁用J-Web虚拟域并限制管理面
影响: Juniper(产品与版本待 NVD/厂商补充)
参考: [参考](https://supportportal.juniper.net/JSA112187)

### WeGIA计费接口未授权SQL注入
[CVE-2026-55680](https://nvd.nist.gov/vuln/detail/CVE-2026-55680) | P1 重点关注 | 开发库/依赖 | CVSS 9.8 | 披露 2026-10-14 | 入库 2026-10-14
未认证攻击者向codigo参数注入SQL,可读取或篡改计费与凭据数据。
复现: 值得 — 未授权POST cadastro_cobranca.php,codigo参数注入SQL · 影响面: WeGIA Web系统,数据库敏感数据
处置: 升级至3.8.6或更高版本,并对codigo参数使用参数化查询
参考: [参考](https://github.com/LabRedesCefetRJ/WeGIA/commit/f819be361f984592c4b5a35db830495b4e2263fa) · [参考](https://github.com/LabRedesCefetRJ/WeGIA/issues/184) · [参考](https://github.com/LabRedesCefetRJ/WeGIA/pull/1705)

### 微软OpenSSH UAF远程RCE
[CVE-2026-97816](https://nvd.nist.gov/vuln/detail/CVE-2026-97816) | P1 重点关注 | 操作系统 | CVSS 9.8 | 披露 2026-10-13 | 入库 2026-10-13
未授权攻击者可经网络向Windows OpenSSH发送特制报文触发UAF并执行代码。
复现: 值得 — 未授权连接Windows OpenSSH服务端口,构造特制报文触发UAF · 影响面: Windows SSH服务,内网广泛部署
处置: 更新Windows OpenSSH至最新补丁版本
影响: Microsoft(产品与版本待 NVD/厂商补充)
参考: [参考](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-97816)

### AnyDesk 未认证堆溢出RCE
[CVE-2026-109390](https://nvd.nist.gov/vuln/detail/CVE-2026-109390) | P1 重点关注 | CVSS 9.8 | 披露 2026-10-12 | 入库 2026-10-12
未认证远程攻击者向 mode 5 流包发送畸形长度，可在 Linux 以 root 执行代码。
复现: 值得 — 构造 mode 5 流包，长度字段未校验触发堆溢出；Linux root。 · 影响面: 远程桌面软件，常暴露公网/内网
处置: 升级 AnyDesk 至 8.0.3；限制公网暴露并禁用不必要远控
参考: [参考](https://anydesk.com/en/changelog/linux) · [参考](https://github.com/v12-security/pocs/tree/main/anydesk)

### CVE-2026-86131
[CVE-2026-86131](https://nvd.nist.gov/vuln/detail/CVE-2026-86131) | CVSS 9.8 | 披露 2026-09-30 | 入库 2026-10-08
复现: 值得
影响: watchguard fireware >=12.0 <12.5.21; watchguard fireware >=12.12 <12.12.3
参考: [厂商通告](https://psirt.watchguard.com/CVE-2026-86131)

### CVE-2026-108172
[CVE-2026-108172](https://nvd.nist.gov/vuln/detail/CVE-2026-108172) | P1 重点关注 | CVSS 9.6 | 披露 2026-12-25 | 入库 2026-12-26
复现: 值得
参考: [参考](https://blog.redteam-pentesting.de/2026/docusnap-deserialization/) · [参考](https://www.docusnap.com/de/on-premises/docs/release-notes/2026-10-27/) · [参考](https://www.docusnap.com/en/on-premises/download)

### CVE-2026-152952
[CVE-2026-152952](https://nvd.nist.gov/vuln/detail/CVE-2026-152952) | P1 重点关注 | OA/协同办公 | CVSS 9.6 | 披露 2026-12-15 | 入库 2026-12-16
复现: 值得
参考: [参考](https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-cf68-pxw7-c8fr) · [参考](https://www.vulncheck.com/advisories/mcp-atlassian-before-0.24.1-ssrf-via-confluence-download-attachment-attachment-id)

### Dell SONiC未认证命令注入
[CVE-2026-103788](https://nvd.nist.gov/vuln/detail/CVE-2026-103788) | P1 重点关注 | CVSS 9.6 | 披露 2026-11-23 | 入库 2026-11-24
邻接网络的未认证攻击者可注入命令并执行，受影响交换机存在被完全接管风险
复现: 值得 — 邻接网络未认证访问交换机管理面，向命令参数注入 · 影响面: 数据中心交换机，管理网暴露
处置: 升级至Dell Enterprise SONiC 4.6.1及以上，隔离管理网段
参考: [参考](https://www.dell.com/support/kbdoc/en-us/000535884/dsa-2026-451-security-update-for-dell-enterprise-sonic-distribution-vulnerabilities)

### obsidian-tc源校验缺失致SSRF
[CVE-2026-77363](https://nvd.nist.gov/vuln/detail/CVE-2026-77363) | P1 重点关注 | CVSS 9.6 | EPSS 0.2% | 披露 2026-10-23 | 入库 2026-10-24
开源,可源码审计复现
远程攻击者可借恶意Origin/Host触发DNS重绑定，访问内网服务
复现: 值得 — Streamable HTTP端点未校验Origin/Host · 影响面: 开源MCP组件,常暴露HTTP服务
处置: 升级到 1.3.1
影响: npm:obsidian-tc < 1.3.1(修复: 1.3.1)

### ClickHouse整数溢出致未授权RCE
[CVE-2026-116366](https://nvd.nist.gov/vuln/detail/CVE-2026-116366) | P1 重点关注 | CVSS 9.5 | 披露 2026-10-30 | 入库 2026-10-31
具有网络访问的未认证用户可触发整数溢出，在特定条件下于ClickHouse服务器执行任意代码
复现: 值得 — 未认证连接ClickHouse服务端口构造整数溢出请求，需满足特定条件 · 影响面: 内网分析型数据库，数据面核心
处置: 升级至厂商修复版本；禁止未授权访问原生与HTTP端口
参考: [参考](https://clickhouse.com/docs/resources/changelogs/security-changelog) · [参考](https://github.com/ClickHouse/ClickHouse/blob/master/SECURITY.md)

### CVE-2026-104848
[CVE-2026-104848](https://nvd.nist.gov/vuln/detail/CVE-2026-104848) | CVSS 9.5 | 披露 2026-10-02 | 入库 2026-10-08
复现: 值得
参考: [参考](https://github.com/tinylibs/tinypool/commit/24df4e730e7d0857a6d226c9b58f8924227404fd) · [参考](https://github.com/tinylibs/tinypool/pull/134) · [参考](https://github.com/tinylibs/tinypool/releases/tag/v2.1.1)

### CVE-2026-104849
[CVE-2026-104849](https://nvd.nist.gov/vuln/detail/CVE-2026-104849) | CVSS 9.5 | 披露 2026-10-02 | 入库 2026-10-08
复现: 值得
参考: [参考](https://github.com/tinylibs/tinypool/commit/f41411a3e23324c674f35a19a3240f7a7c40ffbf) · [参考](https://github.com/tinylibs/tinypool/pull/135) · [参考](https://github.com/tinylibs/tinypool/releases/tag/v2.1.2)

### CVE-2026-100102
[CVE-2026-100102](https://nvd.nist.gov/vuln/detail/CVE-2026-100102) | CVSS 9.5 | 披露 2026-10-05 | 入库 2026-10-08
复现: 值得
参考: [参考](https://portal.perforce.com/s/cve/a91Qi000003FE7NIAW/rce-via-exposed-jdwp-debug-agent-in-p4search)

### CVE-2026-103510
[CVE-2026-103510](https://nvd.nist.gov/vuln/detail/CVE-2026-103510) | CVSS 9.5 | 披露 2026-10-05 | 入库 2026-10-08
复现: 值得
参考: [参考](https://portal.perforce.com/s/cve/a91Qi000003FDw5IAG/authentication-bypass-via-blank-auth-token-in-p4search)

### CVE-2026-160190
[CVE-2026-160190](https://nvd.nist.gov/vuln/detail/CVE-2026-160190) | P1 重点关注 | CVSS 9.4 | 披露 2026-12-26 | 入库 2026-12-27
复现: 值得
参考: [参考](https://siberguvenlik.gov.tr/guvenlik-bildirimleri/detay/tr-26-1820)

### CVE-2026-19759
[CVE-2026-19759](https://nvd.nist.gov/vuln/detail/CVE-2026-19759) | CVSS 9.4 | 披露 2026-09-28 | 入库 2026-10-08
复现: 值得
参考: [参考](https://docs.cloud.google.com/application-integration/docs/security-bulletins#gcp-2026-064) · [参考](https://docs.cloud.google.com/support/bulletins#gcp-2026-064)

### CVE-2026-81867
[CVE-2026-81867](https://nvd.nist.gov/vuln/detail/CVE-2026-81867) | CVSS 9.4 | 披露 2026-09-28 | 入库 2026-10-08
复现: 值得
参考: [参考](https://docs.cloud.google.com/application-integration/docs/security-bulletins#gcp-2026-065) · [参考](https://docs.cloud.google.com/support/bulletins#gcp-2026-065)

### CVE-2026-93903
[CVE-2026-93903](https://nvd.nist.gov/vuln/detail/CVE-2026-93903) | CVSS 9.4 | 披露 2026-09-30 | 入库 2026-10-08
复现: 值得
参考: [参考](https://docs.litespeedtech.com/lsws/changelog/#v6-3-7-build-1) · [参考](https://www.litespeedtech.com/products/litespeed-web-server/release-log)

### CVE-2026-94620
[CVE-2026-94620](https://nvd.nist.gov/vuln/detail/CVE-2026-94620) | CVSS 9.4 | 披露 2026-10-01 | 入库 2026-10-08
复现: 值得
参考: [参考](https://github.com/foundation50/classroom50/commit/79112f33932d1b5c398a8801d97a8813d52d55ce) · [参考](https://github.com/foundation50/classroom50/security/advisories/GHSA-qx2g-vpwq-466c)

### CVE-2026-14984
[CVE-2026-14984](https://nvd.nist.gov/vuln/detail/CVE-2026-14984) | CVSS 9.4 | 披露 2026-10-01 | 入库 2026-10-08
复现: 值得
参考: [参考](https://github.com/mandiant/Vulnerability-Disclosures/blob/master/2026/MNDT-2026-0028.md)

### CVE-2026-55395
[CVE-2026-55395](https://nvd.nist.gov/vuln/detail/CVE-2026-55395) | CVSS 9.4 | 披露 2026-10-01 | 入库 2026-10-08
复现: 值得
参考: [参考](https://github.com/mandiant/Vulnerability-Disclosures/blob/master/2026/MNDT-2026-0031.md)

### CVE-2026-18397
[CVE-2026-18397](https://nvd.nist.gov/vuln/detail/CVE-2026-18397) | CVSS 9.4 | 披露 2026-10-01 | 入库 2026-10-08
复现: 值得
参考: [参考](https://www.thalesgroup.com/en/product-security-incident-response)

### CVE-2026-104480
[CVE-2026-104480](https://nvd.nist.gov/vuln/detail/CVE-2026-104480) | CVSS 9.4 | 披露 2026-10-02 | 入库 2026-10-08
复现: 值得
参考: [参考](https://daveprotocol.com/) · [参考](https://github.com/discord/libdave) · [参考](https://github.com/discord/libdave/commit/9686fbaea864aa19f0675e486672b6a77811b6a1)

### CVE-2026-86325
[CVE-2026-86325](https://nvd.nist.gov/vuln/detail/CVE-2026-86325) | CVSS 9.4 | 披露 2026-10-02 | 入库 2026-10-08
复现: 值得
参考: [参考](https://www.moxa.com/en/support/product-support/security-advisory/mpsa-269540-cve-2026-86325,-cve-2026-86326-two-vulnerabilities-in-protocol-gateways)

### CVE-2026-75937
[CVE-2026-75937](https://nvd.nist.gov/vuln/detail/CVE-2026-75937) | CVSS 9.4 | 披露 2026-10-02 | 入库 2026-10-08
复现: 值得
参考: [参考](https://www.digi.com/resources/security)

### CVE-2025-64393
[CVE-2025-64393](https://nvd.nist.gov/vuln/detail/CVE-2025-64393) | CVSS 9.4 | 披露 2026-10-07 | 入库 2026-10-08
复现: 值得
参考: [参考](https://www.veeam.com/KB4934)

### CVE-2026-112890
[CVE-2026-112890](https://nvd.nist.gov/vuln/detail/CVE-2026-112890) | P1 重点关注 | CVSS 9.3 | 披露 2026-12-26 | 入库 2026-12-26
复现: 值得
参考: [参考](https://supportinfoscale.cloud.com/support-home/kbsearch/article?articleNumber=1000766234&articleTitle=InfoScale_License_Management_Service_LMS_Security_Bulletin_for_CVE_2026_112890&) · [参考](https://www.infoscale.com) · [参考](https://www.veritas.com/support/en_US/doc/170200499-170200512-1)

### CVE-2026-113346
[CVE-2026-113346](https://nvd.nist.gov/vuln/detail/CVE-2026-113346) | P1 重点关注 | ERP/业务系统 | CVSS 9.3 | EPSS 0.5% | 披露 2026-12-25 | 入库 2026-12-26
复现: 值得
参考: [参考](https://jpn.nec.com/security-info/secinfo/nv26-007_en.html)

### CVE-2026-143802
[CVE-2026-143802](https://nvd.nist.gov/vuln/detail/CVE-2026-143802) | P1 重点关注 | CVSS 9.3 | EPSS 0.4% | 披露 2026-12-25 | 入库 2026-12-26
复现: 值得
参考: [参考](https://firebasestorage.googleapis.com/v0/b/vestel-shield.firebasestorage.app/o/PRODUCTION%2F5%2FVSA-5.pdf?alt=media) · [参考](https://tajapps.com/advisories/TAJ-2026-005/)

### CVE-2026-63412
[CVE-2026-63412](https://nvd.nist.gov/vuln/detail/CVE-2026-63412) | P1 重点关注 | CVSS 9.3 | EPSS 0.5% | 披露 2026-11-18 | 入库 2026-12-19
PoC 源码可用
复现: 值得
PoC: [Exploit-Index janephp/janephp(未验证)(有源码)](https://github.com/janephp/janephp)
参考: [参考](https://github.com/janephp/janephp/commit/0ea379deab5689475d62653b408de62ad3611c7a) · [参考](https://github.com/janephp/janephp/pull/960) · [参考](https://github.com/janephp/janephp/releases/tag/v7.12.0)

### CVE-2026-63413
[CVE-2026-63413](https://nvd.nist.gov/vuln/detail/CVE-2026-63413) | P1 重点关注 | CVSS 9.3 | EPSS 0.5% | 披露 2026-11-18 | 入库 2026-12-19
PoC 源码可用
复现: 值得
PoC: [Exploit-Index janephp/janephp(未验证)(有源码)](https://github.com/janephp/janephp)
参考: [参考](https://github.com/janephp/janephp/commit/0ea379deab5689475d62653b408de62ad3611c7a) · [参考](https://github.com/janephp/janephp/pull/960) · [参考](https://github.com/janephp/janephp/releases/tag/v7.12.0)

### Web中间件路径遍历认证绕过
[CVE-2026-137481](https://nvd.nist.gov/vuln/detail/CVE-2026-137481) | P1 重点关注 | Web中间件 | CVSS 9.3 | 披露 2026-11-26 | 入库 2026-11-27
未授权攻击者可构造/public/..;x/admin请求绕过认证中间件，访问受保护资源
复现: 值得 — /public/..;x/admin绕过认证；后端需参数剥离 · 影响面: Web中间件/反向代理，公网入口
处置: 升级中间件；规范化路径并校验后端路由
参考: [参考](https://github.com/traefik/traefik/security/advisories/GHSA-cp28-5662-543f) · [参考](https://www.vulncheck.com/advisories/traefik-before-2.11.62-authorization-bypass-via-sanitizepath-path-parameter-dot-segments)

### MCP Toolbox路径遍历致任意文件读写
[CVE-2026-93328](https://nvd.nist.gov/vuln/detail/CVE-2026-93328) | P1 重点关注 | CVSS 9.3 | 披露 2026-10-26 | 入库 2026-10-27
未授权远程攻击者构造工具调用参数遍历路径，可将主机文件外传至外部GCS桶或覆盖本地任意文件
复现: 值得 — 向cloud-storage源工具调用参数注入../，未授权即可读取主机文件 · 影响面: 数据库MCP服务，多部署于内网
处置: 暂无明确修复版本，建议禁用cloud-storage源并限制Toolbox外部访问
参考: [参考](https://github.com/googleapis/mcp-toolbox/pull/3454)

### CVE-2026-73640
[CVE-2026-73640](https://nvd.nist.gov/vuln/detail/CVE-2026-73640) | CVSS 9.3 | 披露 2026-09-28 | 入库 2026-10-08
复现: 值得
参考: [参考](https://cert.pl/en/posts/2026/09/CVE-2026-73640) · [参考](https://www.dayforce.com/how-we-help/dayforce/payroll-solutions)

### CVE-2026-101891
[CVE-2026-101891](https://nvd.nist.gov/vuln/detail/CVE-2026-101891) | CVSS 9.3 | 披露 2026-09-28 | 入库 2026-10-08
复现: 值得
参考: [参考](https://psirt.watchguard.com/CVE-2026-101891)

### CVE-2026-86102
[CVE-2026-86102](https://nvd.nist.gov/vuln/detail/CVE-2026-86102) | CVSS 9.3 | 披露 2026-09-28 | 入库 2026-10-08
复现: 值得
参考: [参考](https://psirt.watchguard.com/CVE-2026-86102)

### CVE-2026-96428
[CVE-2026-96428](https://nvd.nist.gov/vuln/detail/CVE-2026-96428) | CVSS 9.3 | 披露 2026-09-29 | 入库 2026-10-08
复现: 值得
参考: [参考](https://zuso.ai/cve-advisory/advisory)

### CVE-2026-96429
[CVE-2026-96429](https://nvd.nist.gov/vuln/detail/CVE-2026-96429) | CVSS 9.3 | 披露 2026-09-29 | 入库 2026-10-08
复现: 值得
参考: [参考](https://zuso.ai/cve-advisory/advisory)

### CVE-2026-96431
[CVE-2026-96431](https://nvd.nist.gov/vuln/detail/CVE-2026-96431) | CVSS 9.3 | 披露 2026-09-29 | 入库 2026-10-08
复现: 值得
参考: [参考](https://zuso.ai/cve-advisory/advisory)

### CVE-2026-7192
[CVE-2026-7192](https://nvd.nist.gov/vuln/detail/CVE-2026-7192) | CVSS 9.3 | 披露 2026-09-29 | 入库 2026-10-08
复现: 值得
参考: [参考](https://www.incibe.es/en/incibe-cert/notices/aviso/multiple-vulnerabilities-t-cpe301k-4g-mini-wifi-router-shenzhen-dbit)

### CVE-2026-22094
[CVE-2026-22094](https://nvd.nist.gov/vuln/detail/CVE-2026-22094) | CVSS 9.3 | 披露 2026-09-29 | 入库 2026-10-08
复现: 值得
参考: [参考](https://csirt.divd.nl/DIVD-2026-00001/)

### CVE-2026-74864
[CVE-2026-74864](https://nvd.nist.gov/vuln/detail/CVE-2026-74864) | CVSS 9.3 | 披露 2026-09-30 | 入库 2026-10-08
复现: 值得
参考: [参考](https://cert.pl/en/posts/2026/09/CVE-2026-74864) · [参考](https://forum.yunohost.org/t/sogo-critical-vulnerability-fixed-in-5-8-0-ynh9/42699)

### CVE-2026-76142
[CVE-2026-76142](https://nvd.nist.gov/vuln/detail/CVE-2026-76142) | CVSS 9.3 | 披露 2026-10-01 | 入库 2026-10-08
复现: 值得
参考: [参考](https://docs.genians.com/release/ko/advisories/GN-SA-2026-002.html) · [参考](https://github.com/genians/security-research/security/advisories/GHSA-qf3p-2jpg-3h95)

### CVE-2026-103655
[CVE-2026-103655](https://nvd.nist.gov/vuln/detail/CVE-2026-103655) | CVSS 9.3 | 披露 2026-10-01 | 入库 2026-10-08
复现: 值得
参考: [参考](https://github.com/MISP/MISP/commit/a020fa47b)

### CVE-2026-71449
[CVE-2026-71449](https://nvd.nist.gov/vuln/detail/CVE-2026-71449) | CVSS 9.3 | 披露 2026-10-01 | 入库 2026-10-08
复现: 值得
参考: [参考](https://www.johnsoncontrols.com/trust-center/cybersecurity/security-advisories)

### CVE-2026-91107
[CVE-2026-91107](https://nvd.nist.gov/vuln/detail/CVE-2026-91107) | ERP/业务系统 | CVSS 9.3 | 披露 2026-10-05 | 入库 2026-10-08
复现: 值得
参考: [参考](https://fluidattacks.com/advisories/hearts) · [参考](https://github.com/OS4ED/openSIS-Classic) · [参考](https://github.com/OS4ED/openSIS-Classic/commit/24bb530391a67c114cd4fe3dff65da7e070f5ed1)

### CVE-2026-107104
[CVE-2026-107104](https://nvd.nist.gov/vuln/detail/CVE-2026-107104) | CVSS 9.3 | 披露 2026-10-07 | 入库 2026-10-08
复现: 值得
参考: [参考](https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES01&VLCODE=CIVN-2026-0430)

### CVE-2026-19572
[CVE-2026-19572](https://nvd.nist.gov/vuln/detail/CVE-2026-19572) | CVSS 9.3 | 披露 2026-10-07 | 入库 2026-10-08
复现: 值得
参考: [参考](https://community.revenera.com/s/article/CVE202619572-FlexNet-Publisher-lmadmin-SOAP-Authentication-Bypass-Vulnerability)

### CVE-2026-107103
[CVE-2026-107103](https://nvd.nist.gov/vuln/detail/CVE-2026-107103) | CVSS 9.3 | 披露 2026-10-07 | 入库 2026-10-08
复现: 值得
参考: [参考](https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES01&VLCODE=CIVN-2026-0430)

### CVE-2026-14911
[CVE-2026-14911](https://nvd.nist.gov/vuln/detail/CVE-2026-14911) | ERP/业务系统 | CVSS 9.3 | 披露 2026-10-07 | 入库 2026-10-08
复现: 值得
参考: [参考](https://www.asus.com/security-advisory/)

### CVE-2026-107102
[CVE-2026-107102](https://nvd.nist.gov/vuln/detail/CVE-2026-107102) | CVSS 9.3 | 披露 2026-10-07 | 入库 2026-10-08
复现: 值得
参考: [参考](https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES01&VLCODE=CIVN-2026-0430)

### CVE-2026-103416
[CVE-2026-103416](https://nvd.nist.gov/vuln/detail/CVE-2026-103416) | CVSS 9.3 | 披露 2026-10-07 | 入库 2026-10-08
复现: 值得
参考: [参考](https://github.com/eclipse-threadx/netxduo/security/advisories/GHSA-4x76-j955-qhq2) · [参考](https://gitlab.eclipse.org/security/cve-assignment/-/work_items/356)

### CVE-2026-96408
[CVE-2026-96408](https://nvd.nist.gov/vuln/detail/CVE-2026-96408) | CVSS 9.3 | 披露 2026-10-07 | 入库 2026-10-08
复现: 值得
参考: [参考](https://jvn.jp/en/jp/JVN91153973/) · [参考](https://movabletype.org/news/2026/10/mt-930-released.html) · [参考](https://www.sixapart.jp/movabletype/news/2026/10/07-1100.html)

### CVE-2026-92414
[CVE-2026-92414](https://nvd.nist.gov/vuln/detail/CVE-2026-92414) | CVSS 9.3 | 披露 2026-10-07 | 入库 2026-10-08
复现: 值得
影响: Apache(产品与版本待 NVD/厂商补充)
参考: [参考](https://lists.apache.org/thread.html/gmbsmrs2lycl9nld7rd0h1r1fc4t75qr) · [参考](http://www.openwall.com/lists/oss-security/2026/10/07/27)

### CVE-2026-110355
[CVE-2026-110355](https://nvd.nist.gov/vuln/detail/CVE-2026-110355) | P1 重点关注 | CVSS 9.2 | 披露 2026-12-26 | 入库 2026-12-26
nuclei 模板
复现: 值得
参考: [参考](https://www.pirobase-imperia.com/de/solutions/imperia-cms) · [参考](https://www.rcesecurity.com/advisories/cve-2026-110355/)

### CVE-2026-159278
[CVE-2026-159278](https://nvd.nist.gov/vuln/detail/CVE-2026-159278) | P1 重点关注 | CVSS 9.2 | EPSS 0.6% | 披露 2026-12-24 | 入库 2026-12-25
PoC 源码可用
复现: 值得
PoC: [googlesky/CVE-2026-159278 0★(有源码)](https://github.com/googlesky/CVE-2026-159278)
参考: [参考](https://github.com/Lookyloo/PlaywrightCapture/commit/828c87b8367f84bb515d6c5615dca79be4313e10)

### CVE-2026-149647
[CVE-2026-149647](https://nvd.nist.gov/vuln/detail/CVE-2026-149647) | P1 重点关注 | CVSS 9.2 | 披露 2026-12-16 | 入库 2026-12-16
复现: 值得
参考: [参考](https://github.com/symfony/symfony/commit/e2f2a86d3ff392a2838a5ac2f44192f511143b4f) · [参考](https://github.com/symfony/symfony/security/advisories/GHSA-2gcx-4v3c-p5jr) · [参考](https://symfony.com/cve-2026-149647)

### CVE-2026-73642
[CVE-2026-73642](https://nvd.nist.gov/vuln/detail/CVE-2026-73642) | CVSS 9.2 | 披露 2026-09-28 | 入库 2026-10-08
复现: 值得
参考: [参考](https://cert.pl/en/posts/2026/08/CVE-2026-73640) · [参考](https://www.dayforce.com/how-we-help/dayforce/payroll-solutions)

### CVE-2026-102508
[CVE-2026-102508](https://nvd.nist.gov/vuln/detail/CVE-2026-102508) | CVSS 9.2 | 披露 2026-09-30 | 入库 2026-10-08
复现: 值得
影响: Apache(产品与版本待 NVD/厂商补充)
参考: [参考](https://lists.apache.org/thread.html/o076mcnsx6wnqpdy780m7s6hddbbnjfw) · [参考](http://www.openwall.com/lists/oss-security/2026/09/30/4)

### CVE-2026-74865
[CVE-2026-74865](https://nvd.nist.gov/vuln/detail/CVE-2026-74865) | CVSS 9.2 | 披露 2026-09-30 | 入库 2026-10-08
复现: 值得
参考: [参考](https://cert.pl/en/posts/2026/09/CVE-2026-74864) · [参考](https://forum.yunohost.org/t/sogo-critical-vulnerability-fixed-in-5-8-0-ynh9/42699)

### CVE-2026-101276
[CVE-2026-101276](https://nvd.nist.gov/vuln/detail/CVE-2026-101276) | CVSS 9.2 | 披露 2026-09-30 | 入库 2026-10-08
复现: 值得
参考: [参考](https://newreleases.io/project/github/esnet/iperf/release/3.22)

### CVE-2026-101283
[CVE-2026-101283](https://nvd.nist.gov/vuln/detail/CVE-2026-101283) | CVSS 9.2 | 披露 2026-09-30 | 入库 2026-10-08
复现: 值得
参考: [参考](https://newreleases.io/project/github/esnet/iperf/release/3.22)

### CVE-2026-91135
[CVE-2026-91135](https://nvd.nist.gov/vuln/detail/CVE-2026-91135) | 开发库/依赖 | CVSS 9.2 | 披露 2026-10-02 | 入库 2026-10-08
复现: 值得
影响: Apache(产品与版本待 NVD/厂商补充)
参考: [参考](https://lists.apache.org/thread/33otcgbqd27wf6qq810q56znzbomnhg1) · [参考](https://lists.apache.org/thread/rbpwlhlxnv2qgyk8cfscp2d2fd3p0ojb)

### CVE-2026-107194
[CVE-2026-107194](https://nvd.nist.gov/vuln/detail/CVE-2026-107194) | CVSS 9.2 | 披露 2026-10-07 | 入库 2026-10-08
复现: 值得
参考: [参考](https://jakkaru.de/articles/sungrow-vulnerability-exposes-gigawatts-worldwide) · [参考](https://www.sungrowpower.com/en/products/cloud-software/isolarcloud)

### OpenLearnX钱包登录签名校验绕过
[CVE-2026-163975](https://nvd.nist.gov/vuln/detail/CVE-2026-163975) | P1 重点关注 | CVSS 9.1 | 披露 2027-01-01 | 入库 2027-01-02
未授权攻击者提交任意钱包地址与任意签名即可换取JWT，接管或新建对应钱包账户。
复现: 值得 — 未授权POST /api/auth/wallet-login，任意地址加任意签名换取JWT · 影响面: 钱包登录类小众Web应用
处置: 升级到3.0.1；临时在网关拦截/api/auth/wallet-login
参考: [参考](https://github.com/th30d4y/OpenLearnX/blob/v2.0.4/backend/main.py#L651-L700) · [参考](https://github.com/th30d4y/OpenLearnX/blob/v2.0.4/backend/main.py#L717-L722) · [参考](https://github.com/th30d4y/OpenLearnX/commit/3361a43ef0e9fb0507d959262261b13a49b863c9)

### CVE-2026-160414
[CVE-2026-160414](https://nvd.nist.gov/vuln/detail/CVE-2026-160414) | P1 重点关注 | CVSS 9.1 | 披露 2026-12-26 | 入库 2026-12-27
复现: 值得
参考: [参考](https://github.com/OpenSignLabs/OpenSign/blob/v3.3.3/apps/OpenSignServer/cloud/parsefunction/ContactBookAftersave.js#L28-L33) · [参考](https://github.com/OpenSignLabs/OpenSign/blob/v3.3.3/apps/OpenSignServer/cloud/parsefunction/editContact.js#L45-L50) · [参考](https://github.com/OpenSignLabs/OpenSign/blob/v3.3.3/apps/OpenSignServer/cloud/parsefunction/linkContactToDoc.js#L220-L225)

### CVE-2026-105084
[CVE-2026-105084](https://nvd.nist.gov/vuln/detail/CVE-2026-105084) | P1 重点关注 | CVSS 9.1 | EPSS 0.5% | 披露 2026-12-26 | 入库 2026-12-27
复现: 值得
参考: [参考](https://github.com/translate5/translate5/blob/master/docs/CHANGELOG.md) · [参考](https://www.translate5.net/en/resources#changelog)

### CVE-2026-160189
[CVE-2026-160189](https://nvd.nist.gov/vuln/detail/CVE-2026-160189) | P1 重点关注 | CVSS 9.1 | 披露 2026-12-26 | 入库 2026-12-27
复现: 值得
参考: [参考](https://siberguvenlik.gov.tr/guvenlik-bildirimleri/detay/tr-26-1820)

### CVE-2026-160086
[CVE-2026-160086](https://nvd.nist.gov/vuln/detail/CVE-2026-160086) | P1 重点关注 | 开发库/依赖 | CVSS 9.1 | 披露 2026-12-26 | 入库 2026-12-26
复现: 值得
参考: [参考](https://github.com/goauthentik/authentik/blob/version/2026.5.8/internal/outpost/proxyv2/application/mode_forward.go#L147-L151) · [参考](https://github.com/goauthentik/authentik/blob/version/2026.8.6/src/outpost/proxy/application/handlers/forward.rs#L186-L190) · [参考](https://github.com/goauthentik/authentik/commit/2286e7d90e49a17a50e0bb4251de2f7694e21d1e)

### CVE-2026-160093
[CVE-2026-160093](https://nvd.nist.gov/vuln/detail/CVE-2026-160093) | P1 重点关注 | CVSS 9.1 | 披露 2026-12-26 | 入库 2026-12-26
复现: 值得
参考: [参考](https://github.com/OpenSignLabs/OpenSign/blob/v3.0.1/apps/OpenSignServer/cloud/parsefunction/AuthLoginAsMail.js#L15-L24) · [参考](https://github.com/OpenSignLabs/OpenSign/blob/v3.0.1/apps/OpenSignServer/cloud/parsefunction/SendMailOTPv1.js#L53-L72) · [参考](https://github.com/OpenSignLabs/OpenSign/commit/602c05caba444664b5978154afceadfbdca134a1)

### CVE-2026-159629
[CVE-2026-159629](https://nvd.nist.gov/vuln/detail/CVE-2026-159629) | P1 重点关注 | CVSS 9.1 | 披露 2026-12-25 | 入库 2026-12-25
复现: 值得
参考: [参考](https://github.com/dariol83/ccsds/blob/v1.0.8/eu.dariolucia.ccsds.cfdp/src/main/java/eu/dariolucia/ccsds/cfdp/entity/internal/IncomingCfdpTransaction.java#L1319-L1320) · [参考](https://github.com/dariol83/ccsds/blob/v1.0.8/eu.dariolucia.ccsds.cfdp/src/main/java/eu/dariolucia/ccsds/cfdp/filestore/impl/FilesystemBasedFilestore.java#L296-L303) · [参考](https://github.com/dariol83/ccsds/commit/e88167191707724b2a59c9fdf41d12734d2a1324)

### CVE-2026-159417
[CVE-2026-159417](https://nvd.nist.gov/vuln/detail/CVE-2026-159417) | P1 重点关注 | CVSS 9.1 | 披露 2026-12-24 | 入库 2026-12-25
复现: 值得
参考: [参考](https://github.com/convex/convex-auth/blob/v0.0.98/src/server/implementation/mutations/createVerificationCode.ts#L40-L74) · [参考](https://github.com/convex/convex-auth/commit/a0474d3b8fa2757fb2c24915603e65aaea94c88a) · [参考](https://github.com/convex/convex-auth/security/advisories/GHSA-v5f6-vr9p-5pr6)

### CVE-2026-144507
[CVE-2026-144507](https://nvd.nist.gov/vuln/detail/CVE-2026-144507) | P1 重点关注 | CVSS 9.1 | EPSS 0.3% | 披露 2026-12-08 | 入库 2026-12-16
复现: 值得
参考: [参考](https://metacpan.org/release/NERDVANA/CPAN-InGit-0.011/changes)

### CVE-2026-12069
[CVE-2026-12069](https://nvd.nist.gov/vuln/detail/CVE-2026-12069) | P1 重点关注 | CVSS 9.1 | EPSS 0.3% | 披露 2026-12-08 | 入库 2026-12-16
复现: 值得
参考: [参考](https://support.arm.com/documentation/112827/)

### D-Link DIR-820L上传路径遍历
[CVE-2026-151066](https://nvd.nist.gov/vuln/detail/CVE-2026-151066) | P1 重点关注 | 网络设备 | CVSS 9.1 | 披露 2026-12-13 | 入库 2026-12-14
未授权攻击者用含../的multipart文件名上传，可创建、覆盖或删除root可写文件
复现: 值得 — 向 cfg_op.ccp 上传接口提交含 ../ 的文件名 · 影响面: 边界路由器，管理面暴露公网
处置: 升级至 2.03B01 之后修复固件；无修复则关闭远程管理
影响: D-Link(产品与版本待 NVD/厂商补充)
参考: [参考](https://github.com/V0idTr4ce/iot-security-advisories/blob/c526488b6bfe654d41d267f31fe199759c9989f6/github_public_refs/d-link/dir-820l/2026.12.13-d-link-dir-820l-ccp-multipart-filename-traversal.md) · [参考](https://legacyfiles.us.dlink.com/DIR-820L/DIR-820L_END_OF_SUPPORT_NOTICE.pdf) · [参考](https://supportannouncement.us.dlink.com/announcement/publication.aspx?name=SAP10264)

### Tinyauth路径引用认证绕过
[CVE-2026-137182](https://nvd.nist.gov/vuln/detail/CVE-2026-137182) | P1 重点关注 | CVSS 9.1 | 披露 2026-11-30 | 入库 2026-12-01
开源,可源码审计复现
未授权者引用其他应用公共路径绕过认证；受限用户可引用已授权应用绕过应用级限制。
复现: 值得 — 未授权访问受保护应用时伪造公共路径引用；前置为多应用路径配置 · 影响面: 认证代理，保护内网应用入口
处置: 升级至修复提交847d8325c70b或更高版本
影响: go:github.com/tinyauthapp/tinyauth >= 1.0.1-0.20260314175615-dc3fa58d2187, < 1.0.1-0.20260825140756-847d8325c70b(修复: 1.0.1-0.20260825140756-847d8325c70b)
参考: [参考](https://github.com/tinyauthapp/tinyauth/commit/847d8325c70b64775fdeaf61343c75fdac855009) · [参考](https://github.com/tinyauthapp/tinyauth/pull/1089) · [参考](https://github.com/tinyauthapp/tinyauth/releases/tag/v5.2.0)

### 容器网关路径混淆认证绕过
[CVE-2026-135150](https://nvd.nist.gov/vuln/detail/CVE-2026-135150) | P1 重点关注 | 容器/虚拟化 | CVSS 9.1 | 披露 2026-11-25 | 入库 2026-11-26
PoC 源码可用
攻击者构造请求路径绕过nginx认证，经网关访问Things/Policies API并下发设备消息。
复现: 值得 — 构造含特殊路径请求，使nginx路由到未认证location · 影响面: API网关/设备管理面，可控制设备
处置: 应用网关修复，审查nginx路由并统一鉴权
PoC: [abraxas/cve-2026-135150-lab 1★(有源码)](https://github.com/abraxas/cve-2026-135150-lab)
参考: [参考](https://github.com/eclipse-ditto/ditto/security/advisories/GHSA-f779-cv8j-4p59) · [参考](https://gitlab.eclipse.org/security/cve-assignment/-/work_items/621) · [参考](https://gitlab.eclipse.org/security/vulnerability-reports/-/work_items/1449)

### fastify/express 空段认证绕过
[CVE-2026-124626](https://nvd.nist.gov/vuln/detail/CVE-2026-124626) | P1 重点关注 | CVSS 9.1 | 披露 2026-11-21 | 入库 2026-11-22
未认证客户端发送含空路径段的请求即命中受保护路由，跳过认证中间件直接访问处理器。
复现: 值得 — 入口为动态挂载路径，插入空路径段使路由匹配而中间件跳过 · 影响面: Node Web框架兼容层，公网API服务
处置: 升级 @fastify/express 修复版本并核查中间件挂载
参考: [参考](https://cna.openjsf.org/security-advisories.html) · [参考](https://github.com/fastify/fastify-express/security/advisories/GHSA-662w-h4p6-jq4p)

### @fastify/middie 认证绕过
[CVE-2026-133250](https://nvd.nist.gov/vuln/detail/CVE-2026-133250) | P1 重点关注 | CVSS 9.1 | 披露 2026-11-21 | 入库 2026-11-22
路由与中间件判定不一致，未认证客户端可跳过认证、授权或限流中间件直达受保护处理器。
复现: 值得 — 依赖中间件挂载与前缀路由，构造路径使路由命中而middie跳过 · 影响面: Node中间件引擎，公网API网关
处置: 升级 @fastify/middie 至官方修复版本
参考: [参考](https://cna.openjsf.org/security-advisories.html) · [参考](https://github.com/fastify/middie/security/advisories/GHSA-gcf6-j9m3-p97x)

### Splunk认证绕过可未授权执行SPL
[CVE-2026-76535](https://nvd.nist.gov/vuln/detail/CVE-2026-76535) | P0 立即处置 | 监控运维 | CVSS 9.1 | 披露 2026-11-19 | 入库 2026-11-19
未认证者利用RapidDiag空共享密钥绕过认证，以已认证身份执行任意SPL，读取或操控数据
复现: 值得 — 未授权调用RapidDiag任务收集接口，使用空共享密钥认证 · 影响面: Splunk Enterprise，常承载敏感日志
处置: 升级至10.6.1等厂商修复版本
影响: Splunk(产品与版本待 NVD/厂商补充)
参考: [参考](https://advisory.splunk.com/advisories/SVD-2026-1103) · [技术分析](https://sh3llc0d3.com/blog/splunk-patches-140-flaws-across-enterprise-and-soar-880-including-empty-secret-auth-bypass-and-rce/)

### Aspire Dashboard未授权删遥测
[CVE-2026-118740](https://nvd.nist.gov/vuln/detail/CVE-2026-118740) | P1 重点关注 | ERP/业务系统 | CVSS 9.1 | EPSS 0.9% | 披露 2026-11-12 | 入库 2026-11-13
开源,可源码审计复现
未认证攻击者可通过NotFound路由删除遥测数据，影响监控与诊断信息完整性。
复现: 值得 — 未授权请求Dashboard的NotFound路由触发删除，观察遥测变化。 · 影响面: 开发诊断面板，常暴露内网
处置: 升级到13.6.5；临时限制Dashboard访问或禁用删除接口。
影响: nuget:Aspire.Dashboard.Sdk.linux-x64 < 13.6.5(修复: 13.6.5); nuget:Aspire.Dashboard.Sdk.linux-arm64 < 13.6.5(修复: 13.6.5)

### FortiMail IBE授权错误未授权会话
[CVE-2026-126155](https://nvd.nist.gov/vuln/detail/CVE-2026-126155) | P0 立即处置 | 边界设备/VPN | CVSS 9.1 | 披露 2026-11-11 | 入库 2026-11-11
未授权攻击者经特制HTTP请求获取任意IBE收件人已认证Webmail会话，读写加密邮件。
复现: 值得 — 需启用IBE Webmail；未授权HTTP请求伪造收件人会话 · 影响面: 邮件网关IBE加密邮件场景
处置: 升级FortiMail修复版本；限制IBE Webmail暴露
影响: Fortinet(产品与版本待 NVD/厂商补充)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-207)

### FortiMail IBE越权未授权接管账号
[CVE-2026-126156](https://nvd.nist.gov/vuln/detail/CVE-2026-126156) | P0 立即处置 | 边界设备/VPN | CVSS 9.1 | 披露 2026-11-11 | 入库 2026-11-11
未授权攻击者通过用户可控键值越权，接管任意IBE收件人账号。
复现: 值得 — 需IBE收件人；篡改HTTP请求用户键值接管账号 · 影响面: 邮件网关IBE账号，敏感通信
处置: 升级FortiMail修复版本；检查IBE账号异常
影响: Fortinet(产品与版本待 NVD/厂商补充)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-208)

### FortiMail认证缺陷未授权访问邮箱
[CVE-2026-126157](https://nvd.nist.gov/vuln/detail/CVE-2026-126157) | P0 立即处置 | 边界设备/VPN | CVSS 9.1 | 披露 2026-11-11 | 入库 2026-11-11
未授权攻击者经特制HTTP请求绕过认证，访问其他用户安全邮箱账户。
复现: 值得 — 未授权HTTP请求绕过认证；需目标邮箱账户 · 影响面: 邮件网关，敏感邮件数据
处置: 升级FortiMail修复版本；监控异常邮箱访问
影响: Fortinet(产品与版本待 NVD/厂商补充)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-209)

### FortiAuth授权错误认证绕过
[CVE-2026-126251](https://nvd.nist.gov/vuln/detail/CVE-2026-126251) | P0 立即处置 | 边界设备/VPN | CVSS 9.1 | 披露 2026-11-11 | 入库 2026-11-11
攻击者可利用FortiAuthenticator授权检查缺陷绕过认证，获取未授权访问。
复现: 值得 — 未授权请求触发授权检查缺陷；关注认证接口 · 影响面: 身份认证基础设施，内网核心
处置: 升级FortiAuthenticator修复版本；审计异常登录
影响: Fortinet(产品与版本待 NVD/厂商补充)
参考: [参考](https://fortiguard.fortinet.com/psirt/FG-IR-26-265)

### Keycloak SAML签名绕过致账号接管
[CVE-2026-117691](https://nvd.nist.gov/vuln/detail/CVE-2026-117691) | P1 重点关注 | CVSS 9.1 | 披露 2026-11-05 | 入库 2026-11-06
未认证攻击者可提交伪造的未签名SAML消息,绕过签名校验后接管联邦用户账号。
复现: 值得 — 未授权SAML HTTP-Redirect端点,构造未签名Response替换合法断言 · 影响面: 统一身份认证IdP,常暴露公网
处置: 升级至Red Hat修复版本;强制校验SAML断言签名
影响: Red Hat(产品与版本待 NVD/厂商补充)
参考: [参考](https://access.redhat.com/security/cve/CVE-2026-117691) · [参考](https://bugzilla.redhat.com/show_bug.cgi?id=2561977)

### CWP 重定向后认证绕过
[CVE-2026-73696](https://nvd.nist.gov/vuln/detail/CVE-2026-73696) | P1 重点关注 | CVSS 9.1 | 披露 2026-11-02 | 入库 2026-11-03
未认证攻击者利用重定向后继续执行缺陷绕过用户面板认证，获取 CWP 面板权限。
复现: 值得 — 访问 CWPUserIndex 认证流程，构造重定向请求观察后续执行 · 影响面: 主机控制面板，常暴露公网
处置: 升级 webpanel_version 1.12，限制面板公网访问
参考: [参考](https://control-webpanel.com/changelog) · [参考](https://www.vulncheck.com/advisories/control-web-panel-cwp-execution-after-redirect-in-cwpuserindex)

### 苹果CMS找回密码校验缺失致账号接管
[CVE-2026-116214](https://nvd.nist.gov/vuln/detail/CVE-2026-116214) | P1 重点关注 | 安全设备 | CVSS 9.1 | 披露 2026-10-26 | 入库 2026-10-27
未授权攻击者用自己邮箱通过findpass_msg获取验证码，再以受害者邮箱或手机提交findpass_reset，即可重置任意会员密码
复现: 值得 — 未授权访问 user/findpass_msg 取自己的验证码，再用 victim 邮箱调 findpass_reset · 影响面: 中小型视频/内容站点CMS，公网可达
处置: 升级至 2026.1000.4054 及以上，或临时关闭找回密码相关接口
参考: [参考](https://github.com/maccmspro/maccms10) · [参考](https://github.com/maccmspro/maccms10/blob/7f388ee0008faf5b01e5df7bf5e5a6ff4bbe13e8/application/common/model/User.php#L607-L630) · [参考](https://github.com/maccmspro/maccms10/issues/30)

### WebLogic Core未授权高危
[CVE-2026-87302](https://nvd.nist.gov/vuln/detail/CVE-2026-87302) | P1 重点关注 | Web中间件 | CVSS 9.1 | 披露 2026-10-20 | 入库 2026-10-21
未认证者经HTTP访问WebLogic Core可攻陷服务，CVSS9.1，或致远程控制。
复现: 值得 — 未授权HTTP访问Core组件，具体入口待公告 · 影响面: 公网/内网Web中间件，横向跳板
处置: 升级WebLogic至厂商修复版本；临时限制HTTP访问。
影响: Oracle(产品与版本待 NVD/厂商补充)
参考: [参考](https://www.oracle.com/security-alerts/cpuoct2026.html)

### OpenNMS REST API未授权访问
[CVE-2026-111235](https://nvd.nist.gov/vuln/detail/CVE-2026-111235) | P1 重点关注 | Web框架 | CVSS 9.1 | 披露 2026-10-15 | 入库 2026-10-16
未授权远程攻击者可访问REST API，读取监控资产并增删改资源、伪造或抑制告警。
复现: 值得 — 未授权调用REST接口读取inventory，或增删改资源注入事件 · 影响面: 内网监控平台，管理资产与告警
处置: 升级至官方修复版本，限制REST API公网访问
参考: [参考](https://github.com/OpenNMS/opennms/pull/8934)

### CVE-2026-75969
[CVE-2026-75969](https://nvd.nist.gov/vuln/detail/CVE-2026-75969) | CVSS 9.1 | 披露 2026-09-30 | 入库 2026-10-08
复现: 值得
参考: [参考](https://psirt.havsys.com/)

### CVE-2026-63569
[CVE-2026-63569](https://nvd.nist.gov/vuln/detail/CVE-2026-63569) | CVSS 9.1 | 披露 2026-10-02 | 入库 2026-10-08
复现: 值得
参考: [参考](https://github.com/bcgit/bc-csharp/commit/fe236ad207c5960eeae1ebb6560c783a3bb5b692) · [参考](https://github.com/bcgit/bc-csharp/wiki/CVE-2026-63569)

### CVE-2026-128953
[CVE-2026-128953](https://nvd.nist.gov/vuln/detail/CVE-2026-128953) | P1 重点关注 | CVSS 9.0 | 披露 2026-12-24 | 入库 2026-12-25
复现: 值得
参考: [参考](https://www.dell.com/support/kbdoc/en-us/000543474/dsa-2026-553-security-update-for-dell-system-update-dsu-vulnerabilities)

### CVE-2026-16516
[CVE-2026-16516](https://nvd.nist.gov/vuln/detail/CVE-2026-16516) | CVSS 9.0 | 披露 2026-10-07 | 入库 2026-10-08
复现: 值得
参考: [参考](https://github.com/wolfSSL/wolfssh/commit/31d13697a608fa1bf9eec11aa6eff1503ade836f) · [参考](https://github.com/wolfSSL/wolfssh/issues/1012)

### Theia终端RPC缺失认证可执行命令
[CVE-2026-10054](https://nvd.nist.gov/vuln/detail/CVE-2026-10054) | P1 重点关注 | CVSS 8.8 | EPSS 0.2% | 披露 2026-12-03 | 入库 2026-12-03
PoC 源码可用 | 开源,可源码审计复现
未授权攻击者可绕过WebSocket Origin校验并调用终端RPC，在服务端执行命令。
复现: 值得 — 终端RPC无认证，Origin缺失或THEIA_HOSTS未设 · 影响面: 云IDE/开发平台，常暴露内网
处置: 升级@theia/core与@theia/terminal至1.73.0
影响: npm:@theia/core >= 1.8.1, < 1.73.0(修复: 1.73.0); npm:@theia/terminal >= 1.8.1, < 1.73.0(修复: 1.73.0)
PoC: [googlesky/CVE-2026-10054 0★(有源码)](https://github.com/googlesky/CVE-2026-10054)

### CVE-2026-146633
[CVE-2026-146633](https://nvd.nist.gov/vuln/detail/CVE-2026-146633) | P1 重点关注 | CVSS 8.1 | EPSS 0.7% | 披露 2026-12-07 | 入库 2026-12-18
PoC 源码可用
复现: 值得
影响: supertokens supertokens <0.26.1
PoC: [Exploit-Index supertokens/supertokens-golang(未验证)(有源码)](https://github.com/supertokens/supertokens-golang) · [NVD exploit 引用](https://www.vulncheck.com/advisories/supertokens-golang-before-0.26.1-authentication-bypass-via-missing-id-token-audience-validation)
参考: [参考](https://github.com/supertokens/supertokens-golang/blob/v0.26.0/recipe/thirdparty/providers/oauth2_impl.go) · [官方补丁](https://github.com/supertokens/supertokens-golang/commit/7062b6046f38d1a20c77c589d97897580311a8c2) · [参考](https://github.com/supertokens/supertokens-golang/releases/tag/v0.26.1)
