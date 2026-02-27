# 资产测绘助手（Hunter + Quake）

一个图形化（Web UI）资产测绘工具：输入 IP 或域名后，自动从 Hunter / Quake 聚合结果，并结合本地 DNS 与 SSL 信息，输出去重后的总结果。

## 功能

- 子域名测绘（Hunter / Quake）
- DNS 解析 IP（本地）
- Icon 维度测绘（Hunter，基于目标站点 favicon 摘要）
- SSL 证书维度测绘（本地证书主题 + Quake 证书查询）
- 聚合去重、可视化统计、JSON 导出

## 快速开始

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

打开浏览器访问输出的本地地址（默认 `http://localhost:8501`）。

## 使用说明

1. 在侧边栏输入 `Hunter API Key` 和 `Quake API Key`。
2. 输入目标 `IP` 或 `域名`。
3. 点击“开始测绘”。
4. 查看去重后的数据表、维度汇总柱状图，并可下载 JSON。

## 注意

- API 的具体查询语法或返回结构如有调整，请按平台文档更新代码。
- 若目标未开启 HTTPS，本地 SSL 主题提取会为空。
- 当前实现的 icon 计算为目标 favicon 的 MD5，用于演示聚合流程。
