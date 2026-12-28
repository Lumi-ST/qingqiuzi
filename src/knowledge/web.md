# Web 渗透手册

## 模板扫描(第一步，nuclei 已装)
- `nuclei -u http://<target> -severity critical,high,medium -silent -t /opt/agent/nuclei-templates`
- 定向打法(指纹确认后): `-id CVE-xxxx-xxxxx`、`-tags log4j,shiro`、`-t http/cves/2024/`、
  `http/exposures/`(泄露)、`http/default-logins/`(默认口令)、`http/misconfiguration/`。
- 命中只是线索不是 flag：把 nuclei 报的路径/参数喂进下面的手工验证。

## 注入类
- **SQL 注入**:登录框/搜索/参数逐个试 `'`、`"`、`\`、`and 1=1`、`and 1=2` 对比响应;报错注入、布尔盲注、时间盲注(`sleep(5)`)按序验证;有回显用 sqlmap:`sqlmap -u "<url>" --batch --level 3 --risk 2 --dbs`,注意 --technique 与 --sql-query 找 flag 表。ORDER BY 猜列数,union select 找回显位。
- **命令注入**:`; id`、`| id`、`` `id` ``、`$(id)`、换行注入;无回显用 curl 外带或 sleep 判断。
- **XSS/模板注入(SSTI)**:SSTI 试 `{{7*7}}`、`${7*7}`、`<%= 7*7 %>`;命中后按引擎(jinja2/twig/freemarker)构造 RCE payload。
- **XXE**:XML 输入点塞外部实体读文件/SSRF。
- **文件包含/上传**:LFI 读源码与日志(`php://filter`、`../` 遍历、日志投毒);上传绕过看后缀黑名单、MIME、00 字节、图片马+解析漏洞。

## 认证与会话
- 默认凭据:admin/admin、admin/password、test/test、root/toor 等经典组合;响应差异判断用户名是否存在。
- JWT:alg=none、弱密钥爆破(jwt_tool + rockyou 子集)、kid 注入/路径穿越。
- Session:可预测 ID、cookie 标志缺失、越权(IDOR:改数字/UUID 看他人数据)。
- 暴力破解:注意锁定策略与验证码,控制频率。

## 信息泄露与配置
- 敏感路径:.git/、.svn/、.env、.DS_Store、backup.zip、www.zip、debug、server-status、actuator、swagger、phpinfo。
- 报错页/堆栈:泄露路径、框架版本、SQL 语句。
- 响应头:CSP、Server 版本、自定义头;HTTP 方法枚举(OPTIONS)。
- SSRF:找一切"服务器代发请求"的功能(头像 URL、webhook、import),打内网/云元数据(169.254.169.254)。

## 反序列化与框架漏洞
- Java:Shiro-550(rememberMe AES+CB 链)、Fastjson、Log4j(JNDI)、Struts2(OGNL)、CommonsCollections;识别指纹后找现成链。
- PHP:php_assert、phar 反序列化、ThinkPHP 多版本 RCE、Laravel APP_KEY。
- Python:Pickle、YAML load、Jinja2 SSTI、Werkzeug debugger(pin 计算)。
- .NET:ViewState、Deserialization。

## 拿 shell 之后
- 读配置找数据库凭据 -> 连库找 flag 表;读源码找下一个入口;内网探测见内网手册。
- Web 目录翻找:find / -name "*flag*" 2>/dev/null(限定范围避免超时)。