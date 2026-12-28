# Tool container helpers. All tools run as digest-pinned images (versions/tools.yaml).
# OPTIONAL_TOOLS may be missing on a host: diffoscope only writes the report of a reproducibility difference
# (scripts/verify-repro.sh), and its image has no arm64 build. Every other tool that cannot be pulled fails.
OPTIONAL_TOOLS := diffoscope
.PHONY: tools-pull
tools-pull:
	$(call logged, source scripts/lib/common.sh; \
	  grep -E '^[a-z0-9_-]+:[[:space:]]' versions/tools.yaml \
	  | while read -r name _; do \
	      name=$${name%:}; img=$$(vars_get versions/tools.yaml "$$name"); \
	      log_info "pulling $$img"; \
	      if [[ " $(OPTIONAL_TOOLS) " == *" $$name "* ]]; then \
	        retry 3 $(DOCKER) pull "$$img" || log_warn "$$name is not available here ($$img): no $$name reports"; \
	      else retry 3 $(DOCKER) pull "$$img"; fi; \
	    done)

# Signing keys (melange + cosign), generated in containers. KEY_DIR defaults to ~/.config/valkey-wolfi.
.PHONY: keys
keys:
	$(call logged, scripts/keys.sh)
