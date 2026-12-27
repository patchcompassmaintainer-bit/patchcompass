-- CVEs linked from the CVE List before NVD relays them (CVE_LIST_SYNC). NVD's fetch turns the link into 'nvd'
ALTER TABLE product_vulnerabilities DROP CONSTRAINT product_vulnerabilities_via_check;
ALTER TABLE product_vulnerabilities ADD CONSTRAINT product_vulnerabilities_via_check CHECK (via IN ('nvd', 'distro', 'cve'));
