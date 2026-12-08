GO ?= go
.PHONY: build test vet web e2e fmt fpk assets
build: ; @mkdir -p bin && $(GO) build -trimpath -o bin/fnosvpn ./cmd/fnosvpn
vet:   ; $(GO) vet ./...
test:  ; $(GO) test -race ./...
web:   ; cd web && npm ci && npm run build && cd .. && rm -rf internal/web/dist && cp -r web/dist internal/web/dist
e2e:   ; $(GO) test -tags=e2e ./internal/api/... -v
fmt:   ; gofmt -l -w .
fpk:   ; scripts/build-fpk.sh
assets: ; python3 scripts/gen-assets.py
