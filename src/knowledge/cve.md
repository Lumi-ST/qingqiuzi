  CVE / 产品指纹单（移植：164 条 CVE 情报库）

> 用法：**指纹优先，payload 其次**。实盘 CTF 大半是"组件识别题"：
> 先用指纹判定产品 + 版本区间，再 `kb_lookup("<产品或CVE号>")` 取对应
> payload，最后用真实工具输出背书（证据锚点）。一行一条：
> `产品 | 指纹 | 动作`。

   指纹采集（先查这些，再谈 payload）
- `Set-Cookie: ...rememberMe=deleteMe` -> Shiro（先试 key 长度/padding oracle/gadget）
- `X-Powered-By`、`Server`、错误页签名（Struts2、ThinkPHP 异常页、Drupal）
- `/actuator`、`/env`、`/health`（Spring）；`/druid/`（Druid 监控页）；`/nacos/`
- 特征路径：`/eportal/`（泛微）、`/seeyon/`（致远）、`/u8/` `/uclient/`（用友）、
  `/general/`（通达）、`/dede/`（DedeCMS）、`/wp-`（WordPress）、`/phpmyadmin/`
- 端口 banner：61616 ActiveMQ、22222 Dubbo QoS、2375 Docker API、10250 kubelet、
  2379 etcd、50070 HDFS、15672 RabbitMQ、8088 YARN、6379 Redis、27017 MongoDB
- `robots.txt`、登录页页脚（常泄产品名+版本）、favicon hash

   国产 OA / CMS
- 泛微 e-cology | /eportal/ 或 OA 登录页 | workflow SQLi、session 泄漏
- 泛微 e-office | /officeServer/ | e-bridge 反序列化、SQLi
- 致远 OA seeyon | /seeyon/ | A8/A6 SSRF、session 泄漏、doquery rce
- 用友 NC | /uclient/ 或 NC 登录 | servlet SQLi、uclient 反序列化
- 用友 U8 | /u8/ | getshell、SQLi
- 蓝凌 OA | /landray/ 或 sys/ui | EKIUM 上传、SQLi
- 金蝶 | /k3/ 或 portal | getshell、上传
- 通达 OA | /general/ | isearch SQLi、文件上传
- 万户 ezoffice | /ezoffice/ | 上传
- DedeCMS | /dede/ 或 /plus/ | plus/search SQLi、上传
- Discuz | /forum/ 或 misc.php | misc PHP、archive SQLi
- WordPress | /wp-content/ | 插件洞、xmlrpc 爆破、主题上传
- phpMyAdmin | /phpmyadmin/ | import SQL、配置文件认证
- EmpireCMS | /e/ | search SQLi
- 其他国产 CMS | 登录页签名 | 先认版本，再 kb_lookup 搜技能包

   Java 框架 / 中间件
- Shiro | rememberMe cookie | key<256 -> padding oracle；CC/CB/GC gadget
- Fastjson | @type 回显 / 1.2.24 | templatesImpl JNDI、BCEL
- Log4j2 | ${jndi: 回显 | JNDIlookup（<=2.15），ldap/rmi 外带
- Struts2 | .action + OGNL 报错 | S2-045/057/061、devMode、content-type
- Spring4Shell | class.module.* 回显 | classloader war
- Spring Cloud | /actuator + functionRouter | SpEL（CVE-2022-22963）、gateway
- WebLogic | /console/ 或 wls9 | async 反序列化、T3、SSRF
- JBoss | /invoker/ | JMXInvokerServlet、EJBMC
- Tomcat | manager / PUT | PUT 上传、AJP ghostcat
- Jenkins | /script | Groovy 控制台、CLI 反序列化
- GitLab | 登录页 | 版本 -> SSRF/RCE（13-16.x），CVE-2023-7028 双提交改密
- Gitea / Harbor / Nexus / Drone | 特征 UI | API key、版本 RCE
- Confluence | /pages 或 tocolor | OGNL、SSTI、XXE
- Jira | /secure | CVE-2022-26134 SSTI
- Nacos | /nacos/v1 + derby | SQLi、user-agent、默认 key
- Druid | /druid/ | monitor wallfilter、SQL
- ActiveMQ | 61616 banner | CVE-2023-46604
- XXL-JOB | /xxl-job-admin | executor 反序列化、默认 token
- Elasticsearch | _search script | groovy/script RCE
- Solr | /solr/ | velocity 模板、SSRF
- ThinkPHP | ?s=/ 或异常页 | 日志 getshell、__construct、_method
- Laravel | APP_KEY / debug 页 | 反序列化、debug 模式
- Drupal | /user?_q= | Drupalgeddon SQLi
- Yii / CodeIgniter / Joomla / Magento | 签名 | 先认再 kb_lookup

   云原生 / K8s
- Docker API | 2375 未授权 | 特权容器 -> 宿主机逃逸
- kubelet | 10250 未授权 | 读 pod / exec
- etcd | 2379 | kv 直读（全集群秘密）
- K8s dashboard | token | serviceaccount token 泄漏
- Rancher / ArgoCD / KubeSphere | UI | 版本 -> RCE/CVE
- OpenStack | 5000/8774 | keystone token

   AI / 数据组件（第八十一轮增补）
- Gradio | 7860 / __gradio_mode__ / Server: gradio | component_server 任意
  方法文件读（LFI），image/download 组件 SSRF
- MLflow | /ajax-api/2.0/mlflow/ | tracking server 无鉴权：实验枚举、
  artifact 穿越读盘
- Langflow | /api/v1/ + login | CVE-2025-3248 预认证 RCE：validate/code
  执行 Python
- Ray | 8265 dashboard | /api/jobs/ 提交任务 = RCE、/nodes 摸节点
- Streamlit | _stcore / widget 签名 | UI 壳：旗在配置/表单/静态资产里

   大数据 / 数据库 / 协议
- Hadoop YARN | 8088 未授权 | jobsubmit as-username
- Spark | 8080/6066 | master 未授权、jobsubmit
- HDFS | 50070 | fs shell、datanode 读
- Redis | 6379 未授权 | 主从/模块、SSH key、crontab
- MongoDB | 27017 未授权 | 直读
- Memcached | 11211 | stats settings
- RabbitMQ | 15672 | guest/guest 管理台
- PostgreSQL | 5432 | COPY ... PROGRAM、pg_read_file
- MySQL | 3306 | load_file、secure_file_priv、UDF
- MSSQL | 1433 | xp_cmdshell
- Oracle | 1521 | tns、SQL
- VNC / RDP / SSH / FTP / SMB | banner + 弱口令 | hydra/john、匿名、key 复用
- telnet | 23 | banner + 弱口令

   2024-2026 新条目（持续更新）
- TeamCity | /login + 版本 | 路径穿越 -> RCE（CVE-2024-27198/27199）
- GitLab | 改密流程 | CVE-2023-7028
- Atlassian EAP / data center | 各产品 | 版本 CVE
- MinIO | console | CVE-2024 上传/policy
- Nginx UI / 1Panel / 国产面板 | 特征管理页 | 近期 CVE
- Zabbix | /zabbix/ | CVE-2024-22170 SQLi
- LiteSpeed / WP 新插件 | 管理页签名 | 近期 CVE
- 新前端栈反序列化 / SSRF | payload 签名 | 近期条目

   纪律
- 指纹命中 != 答案：指纹定方向，payload 要真实输出背书。
- 认出产品后先 `kb_lookup("<产品名或CVE号>")`，再手写 payload。
- 指纹不符立刻换方向——不跟同一组件死磕（三账本 TRIED 记账）。
