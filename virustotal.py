"""
VirusTotal check: decide whether a MISP attribute still belongs in Defender.
See the "VirusTotal check" section in README.md.
"""
import base64
import time

import requests

import config

VT_NO_ACTION = "no_action"   # leave the attribute as it is
VT_DISABLE = "disable"       # disable to_ids, do not push
VT_REENABLE = "reenable"     # re-enable to_ids (overrides the warninglist), push

GSB_ENGINE = "Google Safe Browsing"
GSB_TYPES = ("url", "domain", "hostname", "hostname|port")


class VTVerdict:
    def __init__(self, action, reason, add_tags=None, remove_tags=None):
        self.action = action
        self.reason = reason
        self.add_tags = add_tags or []
        self.remove_tags = remove_tags or []


class VirusTotalChecker:
    def __init__(self, misp, logger):
        self.misp = misp
        self.logger = logger

        self.url = getattr(config, "vt_url", "https://www.virustotal.com/api/v3").rstrip("/")
        self.vetted_check_only = getattr(config, "vt_vetted_check_only", False)
        self.only_after_otx = getattr(config, "vt_only_after_otx", False)
        self.new_indicator_days = getattr(config, "vt_new_indicator_days", 3)
        self.safe_threshold = getattr(config, "vt_new_indicator_threshold", 90)
        self.malicious_threshold = getattr(config, "vt_malicious_threshold", 20)
        requests_per_minute = getattr(config, "vt_requests_per_minute", 4)
        self.request_interval = 60 / requests_per_minute if requests_per_minute else 0

        self.warninglist_disabled_tag = getattr(config, "vt_warninglist_disabled_tag", "curation:curated=\"disable_ids_warninglist\"")
        self.warninglist_remove_tags = getattr(config, "vt_warninglist_remove_tags",
                                               [self.warninglist_disabled_tag, "workflow:todo=\"review-for-false-positive\""])
        self.safe_tag = getattr(config, "vt_safe_tag", "curation:curated=\"disable_because_virustotal_safe\"")
        self.gsb_clean_tag = getattr(config, "vt_gsb_clean_tag", "curation:curated=\"google_safe_browsing_clean\"")
        self.malicious_tag = getattr(config, "vt_malicious_tag", "curation:curated=\"keep_ids_because_virustotal_malicious\"")

        self.session = requests.Session()
        self.session.headers["x-apikey"] = config.vt_api_key
        self.last_request = 0
        self.cache = {}
        self.available = True    # False once VirusTotal can't be used for the rest of the run

    def _lookup_path(self, attr_type, value):
        value = value.strip()
        if attr_type in ("md5", "sha1", "sha256"):
            return "files/{}".format(value.lower())
        if attr_type in ("ip-src", "ip-dst", "ip-src|port", "ip-dst|port"):
            return "ip_addresses/{}".format(value.split("|")[0])
        if attr_type in ("domain", "hostname", "hostname|port"):
            return "domains/{}".format(value.split("|")[0].lower())
        if attr_type == "url":
            return "urls/{}".format(base64.urlsafe_b64encode(value.encode()).decode().strip("="))
        return None

    def _get(self, url):
        """
        Returns the VirusTotal object, {} if VirusTotal doesn't know it, None on error.
        """
        if url in self.cache:
            return self.cache[url]

        for attempt in (1, 2):
            wait = self.last_request + self.request_interval - time.time()
            if wait > 0:
                time.sleep(wait)
            self.last_request = time.time()
            try:
                response = self.session.get(url, timeout=(5, 30))
                vt_object = response.json() if response.status_code == 200 else {}
            except (requests.exceptions.RequestException, ValueError) as e:
                self.logger.warning("VirusTotal request failed for {}: {}".format(url, e))
                return None

            if response.status_code == 429 and attempt == 1:
                # Also happens when another tool shares the key; give the quota a minute
                self.logger.warning("VirusTotal rate limit reached, retrying in 60s")
                time.sleep(60)
                continue
            if response.status_code in (200, 404):
                self.cache[url] = vt_object
            elif response.status_code in (401, 403, 429):
                self.available = False
                self.logger.error("VirusTotal returned HTTP {}, no more VirusTotal checks in this run".format(response.status_code))
                return None
            else:
                self.logger.warning("VirusTotal returned HTTP {} for {}".format(response.status_code, url))
                return None
            return self.cache[url]

    def check(self, element):
        """
        Returns a VTVerdict, or None if the attribute could not be checked.
        """
        path = self._lookup_path(element["type"], element["value"])
        if not path or not self.available:
            return None
        vt_object = self._get("{}/{}".format(self.url, path))
        if vt_object is None:
            return None
        if not vt_object:
            return VTVerdict(VT_NO_ACTION, "not known in VirusTotal")
        vt_attributes = vt_object.get("data", {}).get("attributes", {})

        # Too new for the engines to have an opinion. Domains have no submission date, use the registration date.
        first_seen = vt_attributes.get("creation_date" if path.startswith("domains/") else "first_submission_date")
        if first_seen and time.time() - first_seen <= self.new_indicator_days * 86400:
            return VTVerdict(VT_NO_ACTION, "first seen {}, less than {} days ago".format(
                time.strftime("%Y-%m-%d", time.gmtime(first_seen)), self.new_indicator_days))

        # Only count engines that gave a verdict, not those that timed out or don't support the type
        stats = vt_attributes.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        clean = stats.get("harmless", 0) + stats.get("undetected", 0)
        total = malicious + stats.get("suspicious", 0) + clean
        if total == 0:
            return VTVerdict(VT_NO_ACTION, "no engine results")
        malicious_pct = malicious * 100 / total
        clean_pct = clean * 100 / total
        summary = "{}/{} engines malicious, {:.0f}% clean".format(malicious, total, clean_pct)
        is_malicious = malicious_pct >= self.malicious_threshold

        # With to_ids off, only attributes disabled by the warninglist are checked
        if not element.get("to_ids", False):
            if not is_malicious:
                return VTVerdict(VT_NO_ACTION, summary)
            present = {t["name"].lower(): t["name"] for t in element.get("Tag", [])}
            remove_tags = [present[tag.lower()] for tag in self.warninglist_remove_tags if tag.lower() in present]
            return VTVerdict(VT_REENABLE, summary, add_tags=[self.malicious_tag], remove_tags=remove_tags)

        # Never disable what enough engines consider malicious, whatever Google Safe Browsing says
        if is_malicious:
            return VTVerdict(VT_NO_ACTION, summary)
        add_tags = []
        if clean_pct >= self.safe_threshold:
            add_tags.append(self.safe_tag)
        if element["type"] in GSB_TYPES:
            gsb = vt_attributes.get("last_analysis_results", {}).get(GSB_ENGINE, {})
            if gsb.get("result") == "clean":
                add_tags.append(self.gsb_clean_tag)
                summary += ", Google Safe Browsing clean"
        if add_tags:
            return VTVerdict(VT_DISABLE, summary, add_tags=add_tags)
        return VTVerdict(VT_NO_ACTION, summary)

    def update_misp(self, element, verdict):
        """
        Set to_ids and the tags of the attribute in MISP.
        """
        uuid = element["uuid"]
        try:
            attribute = self.misp.get_attribute(uuid, pythonify=True)
            if isinstance(attribute, dict):
                self.logger.error("Unable to fetch attribute {} from MISP: {}".format(uuid, attribute.get("errors")))
                return
            attribute.to_ids = verdict.action == VT_REENABLE
            if self._misp_failed(uuid, self.misp.update_attribute(attribute)):
                return
            for tag in verdict.remove_tags:
                self._misp_failed(uuid, self.misp.untag(uuid, tag))
            for tag in verdict.add_tags:
                self._misp_failed(uuid, self.misp.tag(uuid, tag, local=True))
        except Exception as e:
            self.logger.error("Unable to update attribute {} in MISP: {}".format(uuid, e))

    def _misp_failed(self, uuid, result):
        if isinstance(result, dict) and "errors" in result:
            self.logger.error("Unable to update attribute {} in MISP: {}".format(uuid, result["errors"]))
            return True
        return False
