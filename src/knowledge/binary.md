# 二进制/逆向手册

## 快速分诊
1. `file <bin>`、`checksec --file=<bin>`:架构、是否 PIE/NX/RELRO/canary、动态链接。
2. `strings -n 6 <bin> | head -100`:找提示语、flag 碎片、路径、密钥样式字符串。
3. 跑起来:`./bin` 观察交互;strace/ltrace 看系统调用与库调用(若可用)。

## 静态分析
- radare2:`r2 -A <bin>` 后 `aaa`、`iz`(字符串)、`afl`(函数)、`pdf @ sym.xxx` 反汇编;找 main 之前的初始化、校验函数。
- 有 Ghidra/r2ghidra 时优先反编译看伪 C。
- 逆向目标通常是:找出正确输入(序列号/密码)、绕过校验分支、还原算法。
- 算法题:把校验逻辑转成等式,写 python/z3 求解;哈希题找 salt 与拼接方式。

## 动态调试
- gdb 断点:`b main`、`b *main+offset`、pattern create/search 找溢出偏移。
- 比较函数是关键:定位比较指令,改跳转或改寄存器。
- LD_PRELOAD 劫持库函数(如 strcmp 返回 0)快速绕过校验。

## 漏洞利用(pwn)
- 栈溢出:偏移 -> system("/bin/sh") 或 ROP;one_gadget 找 libc 单地址;ret2csu 处理寄存器受限。
- 格式化字符串:%n 写任意地址,泄露栈/canary 后二次利用。
- 堆利用:UAF/double free -> tcache poisoning;需要精确堆布局,耐心画 chunk 图。
- 保护全开时:先找信息泄露(leak)再谈利用;或转向其他攻击面。
- pwntools 模板:`from pwn import *; io=remote/host...; cyclic_pattern` 等。

## 找 flag 的位置
- 程序内嵌字符串、解密后的内存、输出文件、环境变量;逆向完成后 flag 常以计算结果形式出现(算出正确输入即得 flag)。