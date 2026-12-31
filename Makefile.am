SUBDIRS                   = src www man tests
doc_DATA                  = README.md LICENSE doc/ChangeLog.md
EXTRA_DIST                = README.md LICENSE doc/ChangeLog.md doc/throttle.conf merecat.conf
DISTCHECK_CONFIGURE_FLAGS = --with-systemd=$$dc_install_base/$(systemd) \
                            --enable-htaccess --enable-htpasswd

if HAVE_CONFUSE
dist_sysconf_DATA         = merecat.conf
endif

if HAVE_SYSTEMD
systemd_DATA              = merecat.service
endif

preview:
	@-sh $(srcdir)/www/preview.sh $(PORT)

.PHONY: doc
doc:
	@for file in htpasswd.1 merecat.8 merecat.conf.5 ssi.8; do	\
		out=www/$$file.html; 					\
		sed "s/%TITLE%/$$file/"	< www/header.html > $$out;	\
		mandoc -T html -O fragment -O man=%N.%S.html		\
			man/$$file >> $$out;				\
		cat www/footer.html >> $$out;				\
	done

package build-deb:
	@debuild -uc -us -B --lintian-opts --profile debian -i -I --show-overrides
