import json
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

# 1. Загрузка и нормализация данных из botsv1.json
with open("botsv1.json", "r", encoding="utf-8") as f:
    raw_data = json.load(f)

records = [item.get("result", item) for item in raw_data]
df = pd.json_normalize(records)

list_cols = ["Account_Name", "Account_Domain", "Logon_ID", "Security_ID"]
for col in list_cols:
    if col in df.columns:
        df[f"{col}_clean"] = df[col].apply(
            lambda v: ", ".join(map(str, v)) if isinstance(v, list) else str(v)
        )

df["timestamp"] = pd.to_datetime(
    df["_time"].astype(str).str.replace(" MDT", "", regex=False),
    errors="coerce"
)

df_winevent = df[df["LogName"] == "Security"].copy()
df_dns = df[df["LogName"] == "DNS"].copy()

# 2. Фильтрация подозрительных событий
susp_winevent = df_winevent[
    (df_winevent["EventCode"] == "4703")
    | ((df_winevent["EventCode"] == "4689") & (df_winevent["Exit_Status"] == "0x1"))
    | (df_winevent["EventCode"] == "4624")
    | (
        (df_winevent["EventCode"] == "4688")
        & (df_winevent["Process_Command_Line"].fillna("").str.contains("--ps2", regex=False))
    )
    | (df_winevent["EventCode"] == "4656")
].copy()

susp_dns = df_dns[
    df_dns["eventtype"].apply(
        lambda ev: isinstance(ev, list) and ("suspicious" in ev or "dns_beaconing" in ev)
    )
].copy()

suspicious_summary = pd.DataFrame([
    {"event_label": "4703: Изменение прав/привилегий (Security)", "count": int((df_winevent["EventCode"] == "4703").sum())},
    {"event_label": "4689: Выход процесса с кодом 0x1 (Security)", "count": int(((df_winevent["EventCode"] == "4689") & (df_winevent["Exit_Status"] == "0x1")).sum())},
    {"event_label": "4624: Сетевой вход Type 3 / IPv6 (Security)", "count": int((df_winevent["EventCode"] == "4624").sum())},
    {"event_label": "4688: Запуск PowerShell --ps2 (Security)", "count": int(((df_winevent["EventCode"] == "4688") & (df_winevent["Process_Command_Line"].fillna("").str.contains("--ps2", regex=False))).sum())},
    {"event_label": "4656: Запрос дескриптора cleanmgr (Security)", "count": int((df_winevent["EventCode"] == "4656").sum())},
    {"event_label": "DNS: c2.maliciousdomain.com (beaconing)", "count": int((df_dns["QueryName"] == "c2.maliciousdomain.com").sum())},
    {"event_label": "DNS: ajd92jd9d.com (редкий/DGA домен)", "count": int((df_dns["QueryName"] == "ajd92jd9d.com").sum())},
]).sort_values("count", ascending=False).reset_index(drop=True)

# 3. Сохранение текстового отчёта в TXT
with open("botsv1_analysis_report.txt", "w", encoding="utf-8") as report_file:
    report_file.write("=== ОТЧЁТ ПО АНАЛИЗУ ЛОГОВ BOTSV1 (WinEventLog и DNS) ===\n\n")
    report_file.write(f"Всего записей: {len(df)}\n")
    report_file.write(f"Записей WinEventLog (Security): {len(df_winevent)} (подозрительных: {len(susp_winevent)})\n")
    report_file.write(f"Записей DNS: {len(df_dns)} (подозрительных: {len(susp_dns)})\n\n")
    report_file.write("--- СВОДКА ПОДОЗРИТЕЛЬНЫХ СОБЫТИЙ ---\n")
    report_file.write(suspicious_summary.to_string(index=False))
    report_file.write("\n\n--- ДЕТАЛИ ПОДОЗРИТЕЛЬНЫХ DNS-ЗАПРОСОВ ---\n")
    report_file.write(
        susp_dns[["RecordNumber", "ComputerName", "ClientIP", "QueryName", "QueryType", "ResponseCode", "body"]]
        .to_string(index=False)
    )
    report_file.write("\n\n--- ДЕТАЛИ ПОДОЗРИТЕЛЬНЫХ СОБЫТИЙ WINEVENTLOG ---\n")
    report_file.write(
        susp_winevent[["RecordNumber", "EventCode", "TaskCategory", "ComputerName", "Account_Name_clean", "Process_Name", "New_Process_Name", "Process_Command_Line"]]
        .fillna("-")
        .to_string(index=False)
    )
    report_file.write("\n")

# 4. Сохранение графика в PNG
plt.figure(figsize=(10, 5.5))
sns.set_theme(style="whitegrid")
ax = sns.barplot(
    data=suspicious_summary,
    x="count",
    y="event_label",
    palette="Reds_r"
)
ax.set_title("Подозрительные события в botsv1 (WinEventLog и DNS)", fontsize=13, pad=12)
ax.set_xlabel("Количество записей")
ax.set_ylabel("Тип события / индикатор")

for container in ax.containers:
    ax.bar_label(container, padding=4)

plt.xlim(0, suspicious_summary["count"].max() + 1.5)
plt.tight_layout()
plt.savefig("top_suspicious_events.png", dpi=150)
plt.close()