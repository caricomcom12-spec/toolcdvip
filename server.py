
import os
import re
import ssl
import socket
import json
import ipaddress
import requests
import phonenumbers

from datetime import datetime
from urllib.parse import quote
from flask import Flask, request, jsonify, render_template, session
from phonenumbers import carrier, geocoder, timezone

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "MAY-change-this-key")

TIMEOUT = 12
SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "MAY-GhostTrack-Pro/2.0"})

def get_json(url, params=None):
    response = SESSION.get(url, params=params, timeout=TIMEOUT)
    response.raise_for_status()
    return response.json()

def history():
    if "history" not in session:
        session["history"] = []
    return session["history"]

def save_history(category, query, summary):
    items = history()
    items.append({
        "thoi_gian": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "chuc_nang": category,
        "noi_dung": query,
        "ket_qua": summary
    })
    session["history"] = items[-100:]

def valid_domain(raw):
    domain = raw.strip().lower()
    domain = re.sub(r"^https?://", "", domain)
    domain = domain.split("/")[0].split(":")[0]
    pattern = r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
    return domain if re.fullmatch(pattern, domain) else None

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/history")
def api_history():
    return jsonify(list(reversed(history())))

@app.route("/api/history/clear", methods=["POST"])
def clear_history():
    session["history"] = []
    return jsonify({"success": True})

@app.route("/api/lookup", methods=["POST"])
def lookup():
    body = request.get_json(silent=True) or {}
    kind = str(body.get("type", "")).lower()
    value = str(body.get("value", "")).strip()

    if not value or len(value) > 253:
        return jsonify({"error": "Dữ liệu nhập không hợp lệ."}), 400

    try:
        result = {}

        if kind == "ip":
            ip = ipaddress.ip_address(value)
            if not ip.is_global:
                return jsonify({"error": "Chỉ hỗ trợ tra cứu IP công khai."}), 400

            data = get_json(f"https://ipwho.is/{quote(str(ip))}")
            if not data.get("success"):
                raise ValueError("API không trả về dữ liệu.")

            conn = data.get("connection") or {}
            tz = data.get("timezone") or {}
            result = {
                "Địa chỉ IP": str(ip),
                "Loại IP": data.get("type"),
                "Quốc gia": data.get("country"),
                "Mã quốc gia": data.get("country_code"),
                "Châu lục": data.get("continent"),
                "Tỉnh/khu vực": data.get("region"),
                "Thành phố": data.get("city"),
                "Mã bưu chính": data.get("postal"),
                "ASN": conn.get("asn"),
                "Tổ chức": conn.get("org"),
                "Nhà mạng Internet": conn.get("isp"),
                "Tên miền": conn.get("domain"),
                "Múi giờ": tz.get("id"),
                "Giờ UTC": tz.get("utc")
            }

        elif kind == "myip":
            response = SESSION.get("https://api.ipify.org", timeout=TIMEOUT)
            response.raise_for_status()
            result = {"IP công khai của bạn": response.text.strip()}

        elif kind == "phone":
            parsed = phonenumbers.parse(value, "VN")
            masked = "*" * max(0, len(value) - 4) + value[-4:]
            result = {
                "Số hợp lệ": phonenumbers.is_valid_number(parsed),
                "Có thể dùng": phonenumbers.is_possible_number(parsed),
                "Mã quốc gia": parsed.country_code,
                "Khu vực": phonenumbers.region_code_for_number(parsed),
                "Nhà mạng theo đầu số": carrier.name_for_number(parsed, "en"),
                "Mô tả khu vực": geocoder.description_for_number(parsed, "vi"),
                "Múi giờ": list(timezone.time_zones_for_number(parsed)),
                "Định dạng quốc tế": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
                "Định dạng E164": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
                "Loại số": str(phonenumbers.number_type(parsed)),
                "Số đã ẩn": masked
            }

        elif kind == "username":
            username = value.lstrip("@")
            if not re.fullmatch(r"[A-Za-z0-9._-]{1,50}", username):
                return jsonify({"error": "Username không hợp lệ."}), 400

            platforms = {
                "GitHub": f"https://github.com/{username}",
                "Instagram": f"https://www.instagram.com/{username}/",
                "TikTok": f"https://www.tiktok.com/@{username}",
                "Reddit": f"https://www.reddit.com/user/{username}/",
                "Pinterest": f"https://www.pinterest.com/{username}/",
                "Twitch": f"https://www.twitch.tv/{username}",
                "SoundCloud": f"https://soundcloud.com/{username}",
                "Medium": f"https://medium.com/@{username}",
                "YouTube": f"https://www.youtube.com/@{username}"
            }

            result = {}
            for name, url in platforms.items():
                try:
                    response = SESSION.get(url, timeout=TIMEOUT, allow_redirects=True)
                    if response.status_code == 200:
                        status = "Có phản hồi HTTP 200 - cần kiểm tra lại"
                    elif response.status_code == 404:
                        status = "HTTP 404 - không tìm thấy trang"
                    elif response.status_code in (403, 429):
                        status = "Bị giới hạn - chưa xác minh"
                    else:
                        status = f"HTTP {response.status_code} - chưa xác minh"
                    result[name] = {"trạng thái": status, "đường dẫn": url}
                except requests.RequestException:
                    result[name] = {"trạng thái": "Lỗi kết nối", "đường dẫn": url}

        elif kind == "email":
            match = re.fullmatch(
                r"^[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})$",
                value
            )
            if not match:
                return jsonify({"error": "Email không đúng định dạng."}), 400

            domain = match.group(1).lower()
            data = get_json("https://dns.google/resolve", {"name": domain, "type": "MX"})
            records = [x.get("data") for x in data.get("Answer", [])]
            result = {
                "Định dạng email": "Hợp lệ",
                "Tên miền": domain,
                "Bản ghi MX": records,
                "Trạng thái MX": "Có MX" if records else "Không tìm thấy MX"
            }

        elif kind == "dns":
            domain = valid_domain(value)
            if not domain:
                return jsonify({"error": "Tên miền không hợp lệ."}), 400

            for record_type in ["A", "AAAA", "MX", "NS", "TXT"]:
                try:
                    data = get_json(
                        "https://dns.google/resolve",
                        {"name": domain, "type": record_type}
                    )
                    result[record_type] = [
                        x.get("data") for x in data.get("Answer", [])
                    ]
                except requests.RequestException:
                    result[record_type] = ["Không thể tra cứu"]

        elif kind == "rdap":
            domain = valid_domain(value)
            if not domain:
                return jsonify({"error": "Tên miền không hợp lệ."}), 400

            data = get_json(f"https://rdap.org/domain/{quote(domain)}")
            result = {
                "Tên miền": data.get("ldhName"),
                "Trạng thái": data.get("status"),
                "Nameserver": [
                    x.get("ldhName") for x in data.get("nameservers", [])
                ],
                "Mốc thời gian": data.get("events", []),
                "Nguồn": "RDAP"
            }

        elif kind == "ssl":
            domain = valid_domain(value)
            if not domain:
                return jsonify({"error": "Tên miền không hợp lệ."}), 400

            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=TIMEOUT) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as secure:
                    cert = secure.getpeercert()
                    tls_version = secure.version()

            result = {
                "Tên miền": domain,
                "SSL": "Kết nối thành công",
                "Phiên bản TLS": tls_version,
                "Đơn vị cấp": cert.get("issuer"),
                "Chủ thể": cert.get("subject"),
                "Hiệu lực từ": cert.get("notBefore"),
                "Hết hạn": cert.get("notAfter"),
                "Tên miền phụ": cert.get("subjectAltName")
            }

        else:
            return jsonify({"error": "Chức năng không hợp lệ."}), 400

        save_history(kind.upper(), value, "Đã tra cứu")
        return jsonify({"success": True, "result": result})

    except phonenumbers.NumberParseException:
        return jsonify({"error": "Số điện thoại sai định dạng."}), 400
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except requests.RequestException:
        return jsonify({"error": "Không kết nối được nguồn dữ liệu tra cứu."}), 502
    except (OSError, ssl.SSLError):
        return jsonify({"error": "Không kiểm tra được kết nối hoặc SSL."}), 502
    except Exception:
        app.logger.exception("Lookup error")
        return jsonify({"error": "Đã xảy ra lỗi máy chủ."}), 500

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 10000)))
