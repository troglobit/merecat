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

## Preview default landing page using the local build
preview:
	@-sh $(srcdir)/www/preview.sh $(PORT)

## Update html versions of man pages
.PHONY: doc
doc:
	@for file in htpasswd.1 merecat.8 merecat.conf.5 ssi.8; do	\
		out=www/$$file.html; 					\
		sed "s/%TITLE%/$$file/"	< www/header.html > $$out;	\
		mandoc -T html -O fragment -O man=%N.%S.html		\
			man/$$file >> $$out;				\
		cat www/footer.html >> $$out;				\
	done

## Generate .deb package
package build-deb:
	@debuild -uc -us -B --lintian-opts --profile debian -i -I --show-overrides

## Check if tagged in git, generate sha256 checksums, and move release files
release-hook:
	if [ ! `git tag | grep $(PACKAGE_VERSION)` ]; then				\
		echo;									\
		printf "\e[1m\e[41mCannot find release tag $(PACKAGE_VERSION)\e[0m\n";	\
		printf "\e[1m\e[5mDo release anyway?\e[0m "; read yorn;			\
		if [ "$$yorn" != "y" -a "$$yorn" != "Y" ]; then				\
			printf "OK, aborting release.\n";				\
			exit 1;								\
		fi;									\
		echo;									\
	else										\
		echo;									\
		printf "\e[1m\e[42mFound GIT release tag $(PACKAGE_VERSION)\e[0m\n";	\
		printf "\e[1m\e[44m>>Remember to push tags!\e[0m\n";			\
		echo;									\
	fi
	@for file in $(DIST_ARCHIVES); do		\
		sha256sum $$file > ../$$file.sha256;	\
		mv $$file ../;				\
	done

# Target to run when building a release
release: distcheck release-hook
	@echo
	@echo "Resulting release files:"
	@echo "================================================================="
	@for file in $(DIST_ARCHIVES); do						\
		printf "$$file      \tDistribution tarball\n";				\
		printf "$$file.sha256\t"; cat ../$$file.sha256 | cut -f1 -d' ';		\
	done
