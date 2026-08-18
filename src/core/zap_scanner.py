import argparse
import logging
import sys
import time

import requests

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger(__name__)


class ZAPScanner:
    def __init__(self, zap_host="http://localhost:8080", api_key=""):
        self.zap_host = zap_host.rstrip("/")
        self.api_key = api_key
        self.session = requests.Session()
        self.session.verify = False

    def _zap_request(self, endpoint, params=None):
        url = self.zap_host + endpoint
        if params is None:
            params = {}
        if self.api_key:
            params["apikey"] = self.api_key
        try:
            resp = self.session.get(url, params=params, timeout=120)
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as e:
            logger.error("ZAP API request failed: %s", e)
            raise

    def wait_for_zap(self, timeout=120):
        logger.info("Waiting for ZAP to be ready...")
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                resp = self.session.get(self.zap_host + "/JSON/core/view/version", timeout=5)
                if resp.status_code == 200:
                    logger.info("ZAP is ready")
                    return True
            except requests.RequestException:
                pass
            time.sleep(3)
        logger.error("ZAP did not become ready within %s seconds", timeout)
        return False

    def start_spider(self, target_url):
        logger.info("Starting spider against %s", target_url)
        result = self._zap_request("/JSON/spider/action/scan", {"url": target_url})
        scan_id = result.get("scan")
        logger.info("Spider started with ID: %s", scan_id)
        return scan_id

    def poll_spider(self, scan_id, poll_interval=5, timeout=600):
        logger.info("Polling spider %s...", scan_id)
        deadline = time.time() + timeout
        while time.time() < deadline:
            result = self._zap_request("/JSON/spider/view/status", {"scanId": scan_id})
            status = int(result.get("status", "100"))
            if status >= 100:
                logger.info("Spider completed")
                return True
            logger.info("Spider progress: %d%%", status)
            time.sleep(poll_interval)
        logger.error("Spider timed out")
        return False

    def start_active_scan(self, target_url):
        logger.info("Starting active scan against %s", target_url)
        result = self._zap_request("/JSON/ascan/action/scan", {"url": target_url})
        scan_id = result.get("scan")
        logger.info("Active scan started with ID: %s", scan_id)
        return scan_id

    def poll_active_scan(self, scan_id, poll_interval=10, timeout=1800):
        logger.info("Polling active scan %s...", scan_id)
        deadline = time.time() + timeout
        while time.time() < deadline:
            result = self._zap_request("/JSON/ascan/view/status", {"scanId": scan_id})
            status = int(result.get("status", "100"))
            if status >= 100:
                logger.info("Active scan completed")
                return True
            logger.info("Active scan progress: %d%%", status)
            time.sleep(poll_interval)
        logger.error("Active scan timed out")
        return False

    def get_alerts(self, base_url=None):
        params = {}
        if base_url:
            params["baseurl"] = base_url
        result = self._zap_request("/JSON/core/view/alerts", params)
        alerts = result.get("alerts", [])
        logger.info("Retrieved %d alerts", len(alerts))
        return alerts

    def generate_xml_report(self, output_path="reports/zap_report.xml"):
        logger.info("Generating XML report to %s", output_path)
        resp = self.session.get(
            self.zap_host + "/OTHER/core/other/xmlreport/",
            params={"apikey": self.api_key} if self.api_key else {},
            timeout=60,
        )
        resp.raise_for_status()
        with open(output_path, "wb") as f:
            f.write(resp.content)
        logger.info("XML report saved")
        return output_path

    def run_full_scan(self, target_url, report_path="reports/zap_report.xml"):
        if not self.wait_for_zap():
            logger.error("Aborting: ZAP not available")
            return False

        spider_id = self.start_spider(target_url)
        if not self.poll_spider(spider_id):
            return False

        ascan_id = self.start_active_scan(target_url)
        if not self.poll_active_scan(ascan_id):
            return False

        self.generate_xml_report(report_path)
        return True


def main():
    parser = argparse.ArgumentParser(description="ZAP DAST Scanner")
    parser.add_argument("--target", required=True, help="Target URL to scan")
    parser.add_argument("--zap-host", default="http://localhost:8080", help="ZAP API host")
    parser.add_argument("--api-key", default="", help="ZAP API key")
    parser.add_argument("--report", default="reports/zap_report.xml", help="Output report path")
    args = parser.parse_args()

    scanner = ZAPScanner(zap_host=args.zap_host, api_key=args.api_key)
    success = scanner.run_full_scan(args.target, report_path=args.report)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
