import os
import subprocess
import socket
import time
import sys

# Дизайн-палитра
class C:
    G = '\033[92m'  # Good
    Y = '\033[93m'  # Warning
    R = '\033[91m'  # Danger
    B = '\033[94m'  # Blue
    C = '\033[96m'  # Info
    END = '\033[0m'
    BOLD = '\033[1m'

def animate(text, delay=0.015):
    for char in text:
        sys.stdout.write(char)
        sys.stdout.flush()
        time.sleep(delay)
    print()

def print_banner():
    os.system('clear')
    banner = f"""
{C.B}{C.BOLD}╔══════════════════════════════════════════════════════════╗
║             MOS-ANALYSIS v3.1 : SECURITY AUDIT              ║
║       Профессиональный сканер для М ОС (Red/Blue)        ║
╚══════════════════════════════════════════════════════════╝{C.END}
"""
    animate(banner, 0.002)

def check_sshd():
    animate(f"\n{C.C}[*] Модуль 1: Анализ службы удаленного доступа (SSH)...{C.END}")
    # В М ОС служба называется sshd
    try:
        status = subprocess.run(['systemctl', 'is-active', 'sshd'], capture_output=True, text=True).stdout.strip()
        if status == 'active':
            animate(f"  {C.R}[!] УЯЗВИМОСТЬ: Служба sshd активна!{C.END}")
            return ["SSH включен. Рекомендация: 'systemctl disable --now sshd'"]
        else:
            animate(f"  {C.G}[+] Норма: Служба sshd выключена или неактивна{C.END}")
            return []
    except Exception:
        animate(f"  {C.Y}[?] Инфо: Служба sshd не найдена в системе{C.END}")
        return []

def scan_ports():
    animate(f"\n{C.C}[*] Модуль 2: Сканирование сетевых портов...{C.END}")
    ports = {139: "Samba", 445: "Samba", 5357: "WSDD (Web Services)"}
    issues = []
    for port, name in ports.items():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.1)
            if s.connect_ex(('127.0.0.1', port)) == 0:
                animate(f"  {C.Y}[!] Внимание: Обнаружен открытый порт {port} ({name}){C.END}")
                issues.append(f"Порт {port} ({name}) открыт. Проверьте необходимость.")
            else:
                animate(f"  {C.G}[+] Норма: Порт {port} ({name}) закрыт{C.END}")
    return issues

def check_sudoers():
    animate(f"\n{C.C}[*] Модуль 3: Проверка привилегий пользователей...{C.END}")
    issues = []

    try:
        res = subprocess.run(
            ["getent", "group", "wheel"],
            capture_output=True,
            text=True
        ).stdout.strip()

        if not res:
            animate(f"  {C.G}[+] Норма: Группа wheel пуста{C.END}")
            return []

        users = res.split(":")[-1].split(",")

        for user in users:
            user = user.strip()
            if not user:
                continue

            check = subprocess.run(
                ["sudo", "-l", "-U", user],
                capture_output=True,
                text=True
            ).stdout

            if "(ALL : ALL) ALL" in check or "(ALL) ALL" in check:
                animate(f"  {C.R}[!] УЯЗВИМОСТЬ: {user} имеет полный sudo-доступ!{C.END}")
                issues.append(
                    f"Пользователь '{user}' имеет неограниченные root-права. Рекомендация: ограничить sudo."
                )
            else:
                animate(f"  {C.G}[+] Норма: Права {user} ограничены{C.END}")

    except Exception as e:
        animate(f"  {C.Y}[?] Ошибка анализа sudoers: {e}{C.END}")

    return issues

def main():
    if os.getuid() != 0:
        print(f"{C.R}Ошибка: Запустите программу от имени суперпользователя (sudo)!{C.END}")
        return

    print_banner()
    issues = []
    issues.extend(check_sshd())
    issues.extend(scan_ports())
    issues.extend(check_sudoers())
    issues.extend(check_xxe_protection())

    animate(f"\n{C.B}{C.BOLD}═══════════════════ ОТЧЕТ БЕЗОПАСНОСТИ ═══════════════════{C.END}")
    if not issues:
        animate(f"{C.G}Поздравляем! Система защищена.{C.END}")
    else:
        animate(f"{C.Y}Обнаружены следующие проблемы:{C.END}")
        for i, bug in enumerate(issues, 1):
            animate(f"  {i}. {bug}")
    
    animate(f"\n{C.C}Анализ завершен. Оценка безопасности: {max(0, 100 - len(issues)*25)}/100{C.END}")

if __name__ == "__main__":
    main()
