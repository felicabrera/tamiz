# Derives /etc/tamiz/base.conf from the engine's recommended configuration:
# blocking mode, an absolute unicode map path, and no global audit log (each
# slot sets its own).
s/^SecRuleEngine .*/SecRuleEngine On/
s#^SecUnicodeMapFile unicode.mapping#SecUnicodeMapFile /etc/tamiz/unicode.mapping#
/^SecAuditLog /d
