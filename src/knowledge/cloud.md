# 云安全手册

## 元数据与凭据
- 云元数据服务:169.254.169.254(AWS/阿里云/腾讯云通用思路)。
  - 先试直接 GET:`/latest/meta-data/`、阿里云 `/latest/meta-data/ram/security-credentials/`、腾讯云 `/latest/meta-data/cam/security-credentials/`。
  - SSRF 场景下用 http 工具带重定向跟随打元数据;注意 IMDSv2 需先 PUT token。
  - 拿到临时凭据(STS)后配置对应 CLI/SDK 枚举资源,找 flag(对象存储、数据库快照、用户数据)。
- 配置文件泄露:.aliyun/、.tencentcloud/、aws credentials 文件、代码仓库里的 AK/SK、环境变量(env 命令、/proc/1/environ)。

## 对象存储与配置错误
- OSS/COS/S3 bucket 匿名列举、公共读;桶名猜测(结合题目语义)。
- 预签名 URL 篡改、ACL 公开、跨桶引用。

## 容器与 K8s
- docker group / docker.sock 可写 => 逃逸挂载宿主根目录。
- K8s:apiserver 未授权(6443/8080)、serviceaccount token 滥用、pod 内读 node 凭据、exec 到他人 pod。
- 容器内:检查 cap、seccomp、挂载;特权容器直接 mknod 挂载宿主盘。

## Serverless/函数计算
- 函数角色权限过大 => 横向读其他服务;环境变量里的密钥。

## SSRF→云凭据完整攻击链
- 标准链式套路:SSRF 命中 → 元数据取 STS 临时凭据 → 配置 CLI/SDK 枚举(COS/OSS 桶列表、CVM/实例列表、RAM 子用户与策略)→ flag 高频位置:实例 user-data、桶内对象、快照描述、KMS 别名、镜像自定义标签。
- 厂商差异:AWS/阿里云走 `/latest/meta-data/ram/security-credentials/`,腾讯云走 `/latest/meta-data/cam/security-credentials/`;GCP 必须带请求头 `Metadata-Flavor: Google`;Azure IMDS 必须带 `Metadata: true`;GCP/Azure 可能禁 IP 直连,需经实例内部代理地址。
- SSRF 过滤绕过(元数据地址被拦时):十进制/八进制/十六进制 IP 编码(如 `169.254.169.254` → `2852039166` / `0xa9.0xfe.0xa9.0xfe`)、`0.0.0.0`/`[::]`/`127.1` 变体、DNS rebinding、`user:pass@host` 与 `#`/`?` 截断解析差异、短链跳转。
- 拿到凭据后第一步:调用身份类接口(如 `sts GetCallerIdentity` 等价物)确认身份与权限边界,再按最小权限枚举找 flag;禁止任何写/删操作。

## 容器与 K8s 逃逸判据与手法
- docker.sock 可写:直接调 API 创建特权容器挂载宿主根目录(`docker run -v /:/host ...` 思路),或 `nsenter --target 1` 进入宿主 PID 1 命名空间。
- 逃逸判据速查:`capsh --print` 看 capability、`ls /dev` 看设备、seccomp/apparmor 状态、`cat /proc/1/cgroup` 是否含 docker/containerd 标识;特权容器可直接 mount 宿主磁盘后 chroot。
- K8s 面:`/var/run/secrets/kubernetes.io/serviceaccount/token` + apiserver(6443/8080 未授权访问)、kubelet 10250 只读端口枚举 pod、读取同节点其他 pod 的 env/secret、etcd 2379 未授权。
- 经典 CVE 思路仅作判据参考:runc CVE-2019-5736(覆写 runc 二进制)、cgroup `release_agent` 逃逸;**仅限题目给定靶机范围验证,不做持久化、不改宿主配置**。

## 纪律
- 云操作只读优先;删除/修改类操作除非题目明确要求,一律不做。
- 凭据只用于题目目标范围内的资源枚举。
- 所有逃逸/越权手法仅在题目给定靶机与网段内使用;平台对越界行为有 AI 监考,越界即扣分。