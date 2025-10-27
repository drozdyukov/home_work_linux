import os
import psutil
import time
import json
import subprocess
import logging
from datetime import datetime, timezone

REPORT_DIR = "./reports"
INTERVAL = 300
CRITICAL_MEM = 90
CRITICAL_CPU = 95
CRITICAL_SWAP = 80
MAX_REPORTS = 100

logging.basicConfig(
    level=logging.DEBUG, format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("system_monitor")


def now_utc_iso():
    return (
        datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    )


def gather_system_metrics():
    try:
        mem = psutil.virtual_memory()
        swap = psutil.swap_memory()
        cpu = psutil.cpu_percent(interval=1)
        disk = psutil.disk_usage("/")

        processes = []
        for proc in psutil.process_iter(
            ["pid", "name", "memory_percent", "cpu_percent"]
        ):
            try:
                processes.append(proc.info)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        processes.sort(key=lambda x: x.get("memory_percent", 0), reverse=True)

        metrics = {
            "timestamp": now_utc_iso(),
            "cpu_percent": cpu,
            "memory_percent": mem.percent,
            "swap_percent": swap.percent,
            "available_mem_MB": round(mem.available / 1024 / 1024, 2),
            "used_swap_MB": round(swap.used / 1024 / 1024, 2),
            "disk_usage_percent": disk.percent,
            "load_average": os.getloadavg() if hasattr(os, "getloadavg") else None,
            # "top_memory_processes": top_processes,
        }
        return metrics
    except Exception as e:
        logger.error(f"Ошибка при сборе метрик: {e}")
        return None


def analyze_critical_events():
    events = []

    time_ranges = ["1 hour ago", "6 hours ago", "24 hours ago"]

    try:
        for time_range in time_ranges:
            cmd = ["journalctl", "-k", "--since", time_range, "-n", "300"]
            try:
                journal_out = subprocess.check_output(
                    cmd, text=True, stderr=subprocess.DEVNULL
                )

                logger.debug(
                    f"Проверка логов ядра за {time_range}, строк: {len(journal_out)}"
                )

                critical_patterns = [
                    "out of memory",
                    "killed process",
                    "oom",
                    "oom-killer",
                    "oom_reaper",
                    "segfault",
                    "kernel panic",
                    "invoked oom-killer",
                    "memory: usage",
                ]

                for pattern in critical_patterns:
                    if pattern.lower() in journal_out.lower():
                        lines = journal_out.split("\n")
                        matched_lines = [
                            line for line in lines if pattern.lower() in line.lower()
                        ]

                        if matched_lines:
                            matched_line = matched_lines[0]
                            idx = lines.index(matched_line)
                            context_lines = lines[max(0, idx - 1) : idx + 2]
                            full_context = "\n    ".join(context_lines)
                            context = (
                                full_context[:800] + "..."
                                if len(full_context) > 800
                                else full_context
                            )
                            events.append(
                                f"Обнаружено событие '{pattern}' в логах ядра (за {time_range}):\n    {context}"
                            )
                            logger.warning(
                                f"Найдено критическое событие ядра: {pattern}"
                            )
                if events:
                    break
            except subprocess.CalledProcessError:
                continue
    except Exception as e:
        logger.error(f"Ошибка при анализе логов ядра: {e}")

    logger.debug("Проверка системных логов на критические сообщения...")
    try:
        for time_range in time_ranges:
            cmd = [
                "journalctl",
                "--priority",
                "0..2",
                "--since",
                time_range,
                "-n",
                "500",
            ]
            try:
                critical_logs = subprocess.check_output(
                    cmd, text=True, stderr=subprocess.DEVNULL
                )

                if critical_logs and len(critical_logs.strip()) > 0:
                    logger.warning(
                        f"Обнаружены критические логи (priority 0..2) за {time_range}"
                    )
                    lines = critical_logs.split("\n")

                    for line in lines:
                        if line.strip():
                            context = line[:500] + "..." if len(line) > 500 else line
                            events.append(
                                f"Критический лог (journalctl):\n    {context}"
                            )

                    break
            except subprocess.CalledProcessError:
                continue
    except Exception as e:
        logger.debug(f"Ошибка при чтении системных логов journalctl: {e}")

    if not events:
        logger.debug("Проверка файлов логов /var/log/... на OOM и ошибки ядра...")
        log_files = ["/var/log/kern.log", "/var/log/syslog"]
        for log_file in log_files:
            try:
                if os.path.exists(log_file):
                    cmd = (
                        f"tail -n 500 {log_file} | "
                        f"grep -iE 'oom|killed process|out of memory' | head -20"
                    )
                    grep_output = subprocess.check_output(
                        cmd, shell=True, text=True, stderr=subprocess.DEVNULL
                    )
                    if grep_output.strip():
                        logger.warning(f"Найдены события OOM в {log_file}")
                        lines = grep_output.split("\n")[:10]
                        for line in lines:
                            if line.strip():
                                context = (
                                    line[:500] + "..." if len(line) > 500 else line
                                )
                                events.append(f"Найдено в {log_file}:\n    {context}")
                        break
            except Exception as e:
                logger.debug(f"Не удалось прочитать {log_file}: {e}")
                continue

    return events


def check_critical_conditions(metrics):
    warnings = []

    if not metrics:
        return ["Не удалось собрать метрики системы"]

    if metrics["memory_percent"] > CRITICAL_MEM:
        warnings.append(f"Высокое использование RAM: {metrics['memory_percent']}%")

    if metrics["cpu_percent"] > CRITICAL_CPU:
        warnings.append(f"Высокая загрузка CPU: {metrics['cpu_percent']}%")

    if metrics["swap_percent"] > CRITICAL_SWAP:
        warnings.append(f"Высокое использование swap: {metrics['swap_percent']}%")

    if metrics.get("disk_usage_percent", 0) > 90:
        warnings.append(
            f"Высокое использование диска: {metrics['disk_usage_percent']}%"
        )

    return warnings


def save_report(metrics, critical_events, warnings):

    try:
        os.makedirs(REPORT_DIR, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        json_path = os.path.join(REPORT_DIR, f"report_{ts}.json")
        log_path = os.path.join(REPORT_DIR, f"report_{ts}.log")

        data = {
            "timestamp": now_utc_iso(),
            "metrics": metrics,
            "critical_events": critical_events,
            "warnings": warnings,
            "is_critical": bool(critical_events or warnings),
        }

        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

        with open(log_path, "w", encoding="utf-8") as f:
            f.write(f"=== ОТЧЁТ МОНИТОРИНГА СИСТЕМЫ ===\n")
            local_time = (
                datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
            )
            f.write(f"Время UTC: {data['timestamp']}\n")
            f.write(f"Местное время: {local_time}\n\n")

            if metrics:
                f.write("МЕТРИКИ:\n")
                f.write(f"  CPU: {metrics['cpu_percent']}%\n")
                f.write(
                    f"  RAM: {metrics['memory_percent']}% (доступно: {metrics['available_mem_MB']} MB)\n"
                )
                f.write(
                    f"  Swap: {metrics['swap_percent']}% (используется: {metrics['used_swap_MB']} MB)\n"
                )
                if metrics.get("disk_usage_percent"):
                    f.write(f"  Диск: {metrics['disk_usage_percent']}%\n")
                if metrics.get("load_average"):
                    f.write(f"  Load average: {metrics['load_average']}\n")

            f.write("\nСТАТУС:\n")
            if warnings:
                f.write("ПРЕДУПРЕЖДЕНИЯ:\n")
                for w in warnings:
                    f.write(f"    - {w}\n")
            else:
                f.write("Нет предупреждений\n")

            if critical_events:
                f.write("КРИТИЧЕСКИЕ СОБЫТИЯ:\n")
                for e in critical_events:
                    f.write(f"    - {e}\n")
            else:
                f.write("Критических событий не обнаружено\n")

        logger.info(f"Отчёт сохранён: {json_path}")
        if warnings or critical_events:
            logger.warning("Обнаружены проблемы в системе!")

        return json_path, log_path

    except Exception as e:
        logger.error(f"Ошибка при сохранении отчёта: {e}")
        return None, None


def main():
    logger.info(f"Мониторинг запущен. Интервал: {INTERVAL} сек, папка: {REPORT_DIR}")
    for i in range(INTERVAL, 0, -1):
        print(f"\rПроверка через: {i} сек", end="", flush=True)
        time.sleep(1)
    print()
    time.sleep(INTERVAL)
    iteration = 0

    try:
        while True:
            iteration += 1
            current_time = (
                datetime.now(timezone.utc)
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z")
            )
            logger.info(f"Итерация #{iteration} - сбор метрик в {current_time} UTC")

            metrics = gather_system_metrics()
            critical_events = analyze_critical_events()
            warnings = check_critical_conditions(metrics)

            if warnings or critical_events:
                logger.warning("Обнаружены критические значения или события!")

            save_report(metrics, critical_events, warnings)

            logger.info(f"Ожидаю {INTERVAL} секунд до следующей проверки...")
            for i in range(INTERVAL, 0, -1):
                print(f"\rСледующая проверка через: {i} сек", end="", flush=True)
                time.sleep(1)
            print()

    except KeyboardInterrupt:
        logger.info("Работа завершена пользователем")
    except Exception as e:
        logger.error(f"Неожиданная ошибка: {e}")
        raise


if __name__ == "__main__":
    main()
