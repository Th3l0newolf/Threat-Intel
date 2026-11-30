# Fail2Install: Critical RCE vulnerability in the Drupal core


CVE-2026-132165 (also known as Fail2Install) is a critical remote code execution (RCE) vulnerability in the Drupal core installer with a CVSS score of 9.8. The flaw allows unauthenticated, anonymous attackers to force a live Drupal site back into its initial installation state, enabling them to hijack the database configuration, take over the administrator account, or execute arbitrary PHP code. Exploitation in the wild was detected as early as November 19, 2026, prompting CISA to add the vulnerability to its Known Exploited Vulnerabilities (KEV) catalog on November 24, 2026.



## Technical Details

The vulnerability lies within the Drupal installer’s (/core/install.php) logic for verifying whether an active site installation already exists. Drupal attempts to verify an installation by establishing a connection to the database configured in settings.php and checking for existing tables. However, if this check fails due to database connectivity errors, the installer interprets the error as a sign that the site has not yet been set up. If a subsequent check in the same web request succeeds, the installer mistakenly concludes it is working on a fresh installation and serves the setup forms to the anonymous visitor.  




## Affected Products

| Affected Drupal Version | Current Branch Status | Recommended Mitigation Action |
|---|---|---|
| 11.4.x | Supported | Upgrade to **11.4.13** |
| 11.3.x | Supported | Upgrade to **11.3.22** |
| 11.2.x and earlier 11.x | End of Life (EOL) | Upgrade to **11.3.22 or 11.4.13** |
| 10.6.x | Supported | Upgrade to **10.6.22** |
| 10.5.x and earlier 10.x | End of Life (EOL) | Upgrade to **10.6.22 or a fixed 11.x release** |
| Drupal 8 and Drupal 9 | End of Life (EOL) | Perform a major upgrade to a supported branch |


## Recommendations
1.**Apply Official Patches Immediately (Priority 1)**
Upgrade all production, staging, and development instances of Drupal to the respective secure versions: 11.4.13, 11.3.22, or 10.6.22

2.**Restrict Access to the Installer**
For EOL installations that cannot be patched immediately, or as a general defense-in-depth practice on patched systems, block public web access to /core/install.php in your web server configuration (Nginx/Apache) or via the .htaccess file:
<Files “install.php”>

**block public web access to /core/install.php in your web server configuration (Nginx/Apache) or via htaccess file** 

```htaccess file 
<Files “install.php”>
#Block public access
Require local
</Files>
```
Source: https://www.drupal.org/sa-core-2026-019 
