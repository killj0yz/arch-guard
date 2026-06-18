#!/usr/bin/env bash

VERSION="1.0"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
affected_file="$script_dir/AUR.txt"
tmp_dir="/tmp/arch-guard-audit"

GREEN="\033[38;5;46m"
DIM_GREEN="\033[38;5;34m"
RED="\033[31m"
YELLOW="\033[33m"
RESET="\033[0m"

AUR_HELPER=""

suspicious_patterns=(
    "curl"
    "wget"
    "nc "
    "netcat"
    "bash -c"
    "sh -c"
    "eval"
    "base64"
    "chmod +x"
    "/tmp/"
    "systemctl"
    "sudo"
    "rm -rf"
)

banner() {
    echo -e "${GREEN}"
    cat << "EOF"
 █████╗ ██████╗  ██████╗██╗  ██╗      ╭───────╮
██╔══██╗██╔══██╗██╔════╝██║  ██║  ╭───┤  ◉ ◉  ├───╮
███████║██████╔╝██║     ███████║  │   │   ◎   │   │
██╔══██║██╔══██╗██║     ██╔══██║  ╰───┤       ├───╯
██║  ██║██║  ██║╚██████╗██║  ██║      ╰─┬───┬─╯
╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝    ╱╲  │   │  ╱╲
                                  ╱  ╲ │   │ ╱  ╲
 ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗│   │╱    ╲
██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗
██║  ███╗██║   ██║███████║██████╔╝██║  ██║
██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║
╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝
 ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝

┌──────────────────────────────────────────────┐
│      Arch Linux Security Audit Assistant     │
│                    v1.0                      │
│                                              │
│  • Known Compromised AUR Package Detection   │
│  • Installed AUR Package Auditing            │
│  • Pending AUR Update Verification           │
│  • Safe Update Assistance                    │
└──────────────────────────────────────────────┘

                    by Killj0yz
EOF
    echo -e "${RESET}"
}

ask_yes_no() {
    local question="$1"
    local answer

    while true; do
        read -rp "$question [y/n]: " answer

        case "$answer" in
            y|Y|yes|YES) return 0 ;;
            n|N|no|NO) return 1 ;;
            *) echo "Please answer y or n." ;;
        esac
    done
}

loading_bar() {
    local message="$1"

    echo -ne "${DIM_GREEN}$message ${RESET}"
    for i in {1..25}; do
        echo -ne "${GREEN}#${RESET}"
        sleep 0.04
    done
    echo
}

check_dependencies() {
    if ! command -v pacman >/dev/null 2>&1; then
        echo -e "${RED}[!] pacman was not found. This tool is designed for Arch-based systems.${RESET}"
        exit 1
    fi

    if command -v paru >/dev/null 2>&1; then
        AUR_HELPER="paru"
    elif command -v yay >/dev/null 2>&1; then
        AUR_HELPER="yay"
    else
        echo -e "${RED}[!] No supported AUR helper found. Please install yay or paru.${RESET}"
        exit 1
    fi

    echo -e "${DIM_GREEN}[*] Detected AUR helper: $AUR_HELPER${RESET}"
}

check_compromised_packages() {
    echo -e "${DIM_GREEN}[*] Checking installed AUR packages against known compromised database...${RESET}"

    if [[ ! -f "$affected_file" ]]; then
        echo -e "${RED}[!] Missing AUR.txt file.${RESET}"
        echo -e "${YELLOW}[*] Expected location: same directory as the arch-guard script.${RESET}"
        exit 1
    fi

    local found=0
    local installed_aur
    installed_aur=$(pacman -Qm | awk '{print $1}')

    while read -r package; do
        [[ -z "$package" ]] && continue
        [[ "$package" =~ ^# ]] && continue

        if echo "$installed_aur" | grep -Fqx "$package"; then
            echo -e "${RED}[!] MATCH: affected package installed: $package${RESET}"
            found=1
        fi
    done < "$affected_file"

    if [[ $found -eq 1 ]]; then
        echo -e "${RED}[!] Known compromised AUR package detected.${RESET}"

        if ask_yes_no "Stop before continuing?"; then
            echo "Stopped."
            exit 1
        fi
    else
        echo -e "${GREEN}[✓] No known compromised AUR packages found.${RESET}"
    fi
}

scan_packages() {
    local scan_name="$1"
    local packages="$2"
    local suspicious=0

    if [[ -z "$packages" ]]; then
        echo -e "${GREEN}[✓] No packages found for: $scan_name${RESET}"
        return 0
    fi

    echo
    echo -e "${DIM_GREEN}[*] $scan_name:${RESET}"
    echo "$packages"
    echo

    rm -rf "$tmp_dir"
    mkdir -p "$tmp_dir"
    cd "$tmp_dir" || exit 1

    for package in $packages; do
        if [[ "$package" == *-debug ]]; then
            echo -e "${YELLOW}[-] Skipping debug package: $package${RESET}"
            continue
        fi

        echo -e "${DIM_GREEN}=== Auditing $package ===${RESET}"

        rm -rf "$package"

        if ! "$AUR_HELPER" -G "$package" >/dev/null 2>&1; then
            echo -e "${YELLOW}[-] Could not fetch PKGBUILD for $package — skipping.${RESET}"
            echo -e "${YELLOW}    It may be a local, debug, renamed, or removed AUR package.${RESET}"
            continue
        fi

        if [[ ! -d "$package" ]]; then
            echo -e "${YELLOW}[-] PKGBUILD folder was not created for $package — skipping.${RESET}"
            continue
        fi

        for pattern in "${suspicious_patterns[@]}"; do
            if grep -Rni -- "$pattern" "$package/PKGBUILD" "$package"/*.install 2>/dev/null; then
                echo -e "${YELLOW}[!] Review pattern found in $package: $pattern${RESET}"
                suspicious=1
            fi
        done

        echo
    done

    if [[ $suspicious -eq 1 ]]; then
        echo -e "${RED}[!] Arch Guard found PKGBUILD content worth reviewing.${RESET}"
        echo -e "${YELLOW}[*] This does not prove malware. It means manual review is sensible.${RESET}"
        echo -e "${YELLOW}[*] Review downloaded audit files in: $tmp_dir${RESET}"
        echo

        if ask_yes_no "Stop here?"; then
            echo "Stopped."
            exit 1
        fi

        echo -e "${YELLOW}[!] Continuing despite warnings.${RESET}"
    else
        echo -e "${GREEN}[✓] No suspicious PKGBUILD patterns found for: $scan_name${RESET}"
    fi
}

audit_installed_aur() {
    loading_bar "Scanning installed AUR packages"

    local installed_packages
    installed_packages=$(pacman -Qm | awk '{print $1}')

    scan_packages "Installed AUR packages" "$installed_packages"
}

audit_pending_aur_updates() {
    loading_bar "Scanning pending AUR updates"

    local aur_updates
    aur_updates=$("$AUR_HELPER" -Qua | awk '{print $1}')

    scan_packages "Pending AUR updates" "$aur_updates"
}

show_audit_menu() {
    echo
    echo -e "${GREEN}What would you like Arch Guard to audit?${RESET}"
    echo "1) Installed AUR packages"
    echo "2) Pending AUR updates only"
    echo "3) Both installed AUR packages and pending AUR updates"
    echo "4) Skip PKGBUILD audit"
    echo

    while true; do
        read -rp "Choose an option [1-4]: " choice

        case "$choice" in
            1) audit_installed_aur; break ;;
            2) audit_pending_aur_updates; break ;;
            3)
                audit_installed_aur
                audit_pending_aur_updates
                break
                ;;
            4)
                echo -e "${YELLOW}[!] Skipping PKGBUILD audit.${RESET}"
                break
                ;;
            *)
                echo "Please choose 1, 2, 3, or 4."
                ;;
        esac
    done
}

banner

echo -e "${DIM_GREEN}[*] Initialising Arch Guard v$VERSION...${RESET}"
echo -e "${DIM_GREEN}[*] Loading compromised package database...${RESET}"
echo -e "${DIM_GREEN}[*] Using compromised package database.${RESET}"
echo -e "${DIM_GREEN}[*] Loading PKGBUILD audit rules...${RESET}"
echo -e "${GREEN}[✓] Ready.${RESET}"
echo

check_dependencies

if ! ask_yes_no "Would you like Arch Guard to check your system?"; then
    echo "Cancelled."
    exit 0
fi

echo

if ask_yes_no "Check for known compromised AUR packages first?"; then
    check_compromised_packages
else
    echo -e "${YELLOW}[!] Skipping compromised AUR package check.${RESET}"
fi

show_audit_menu

echo

if ask_yes_no "Would you like to update your system now?"; then
    "$AUR_HELPER" -Syu
else
    echo "Update cancelled."
fi
