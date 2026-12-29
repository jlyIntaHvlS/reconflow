# 复制为 config.sh 后按需修改；config.sh 已在 .gitignore 中
DOMAIN="${DOMAIN:-example.com}"
OUTDIR="${OUTDIR:-output}"
PORTS="${PORTS:-80,443,8000,8080,8443}"
THREADS="${THREADS:-50}"
PATHDICT="${PATHDICT:-wordlists/pathdict.txt}"
# 可选：GitHub Token 不要写这里，从环境变量 GITHUB_TOKEN 取
