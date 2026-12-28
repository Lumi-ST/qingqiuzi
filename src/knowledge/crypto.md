# 密码学/杂项手册

## 经典密码
- 凯撒/维吉尼亚:cyberchef 或 python 爆破位移;词频统计。
- 摩斯/-base 家族:base64/32/16 多层嵌套,注意 URL/base64 变体字母表。
- 栅栏/猪旋盘/Playfair:识别密文形态后套解密脚本。
- 一次性密码本/异或:重复密钥检测(repeating-key XOR),找密钥长度后按列频率分析;已知明文攻击。

## 公钥密码
- RSA:
  - n 小 => 直接分解(yafu/Factordb);p,q 相近 => fermat 分解;
  - e 小且 m 小 => 开方即得;共模攻击;多素数;Wiener(大 d 小 n);
  - 泄露 dP/dQ => 分解 n;已知 p 缺 q => 直接算。
- ECC/椭圆曲线:弱参数、小阶子群、无效曲线攻击(场景少,先排查)。

## 哈希
- 弱哈希(MD5/SHA1)长度扩展、碰撞演示;
- 哈希识别(hashid/hash-identifier);rainbow/在线库只用于明显弱口令;
- JWT 弱密钥爆破(hcjwt/jwt_tool)。

## 随机数与侧信道
- python random 未 seeding 可预测(已知若干输出 => 恢复状态);
- 时间侧信道:响应时间差异提取字符(盲注思路)。

## 杂项高频
- 隐写:图片(binwalk/stegano/zsteg/EXIF)、音频(spk)、PDF、压缩包伪加密/注释;
- 二维码/条码识别(zbarimg 若可用,否则 pip 装);
- 文件解析:pcap(Wireshark/tshark 提取对象与凭据)、内存镜像、Office 文档宏与隐藏 sheet;
- 编码链:先识别再逐层剥。

## 纪律
- 先判断题目类别再投入,避免在错误方向上烧时间;
- 爆破类操作限定本地小字典,不打在线服务。