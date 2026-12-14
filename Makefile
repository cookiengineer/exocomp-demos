GO ?= go
HARNESS := $(GO) -C e2e-tests run ./harness
BINARY := $(CURDIR)/build/harness

FFMPEG ?= ffmpeg
DISPLAY ?= :0
FPS ?= 30
CRF ?= 18
# PulseAudio source to record. `default` follows the configured default source
# (e.g. the Scarlett 2i2); use `AUDIO=` to record video only.
AUDIO ?= default
# Input channel handling. A mono mic usually shows up as the left channel of a
# stereo source, which leaves the recorded right channel silent. Downmix to mono
# and copy it into both output channels instead. Use `AUDIO_AF=` to keep the
# source layout, or a custom filtergraph such as `pan=stereo|c0=c0|c1=c0`.
AUDIO_AF ?= aformat=channel_layouts=mono,pan=stereo|c0=c0|c1=c0

SCREENS := left right both
DEMO_SCREEN := $(or $(SCREEN),$(firstword $(filter $(SCREENS),$(MAKECMDGOALS))),left)

# Screen geometry for two 1920x1080 monitors side by side.
DEMO_X_left := 0
DEMO_X_right := 1920
DEMO_X_both := 0

DEMO_SIZE_left := 1920x1080
DEMO_SIZE_right := 1920x1080
DEMO_SIZE_both := 3840x1080

X_OFFSET := $(DEMO_X_$(DEMO_SCREEN))
SIZE ?= $(DEMO_SIZE_$(DEMO_SCREEN))

OUTPUT ?= $(CURDIR)/build/recordings/demo-$(DEMO_SCREEN)-$(shell date +%Y%m%d-%H%M%S).mp4

.PHONY: all harness test lint demo-list demo-start demo-build demo-stop demo-stop-images demo-status demo-check demo-smoke demo-record clean

all: harness

harness:
	$(GO) -C e2e-tests build -o $(BINARY) ./harness

test:
	$(GO) -C e2e-tests test ./...

lint:
	$(GO) -C e2e-tests vet ./...

demo-list:
	$(HARNESS) list

demo-start:
	$(HARNESS) start --all

demo-build:
	$(HARNESS) build --all

demo-stop:
	$(HARNESS) stop --all

demo-stop-images:
	$(HARNESS) stop --all --images

demo-status:
	$(HARNESS) status

demo-check:
	$(HARNESS) check --all

demo-smoke:
	$(HARNESS) build --all
	$(HARNESS) start --all
	$(HARNESS) check --all
	$(HARNESS) stop --all

# `make demo-record left|right|both` passes the screen name as an extra goal.
# Stub out those goals so make does not report them as missing targets.
ifneq ($(filter demo-record,$(MAKECMDGOALS)),)
DEMO_SCREEN_GOALS := $(filter $(SCREENS),$(MAKECMDGOALS))
ifneq ($(DEMO_SCREEN_GOALS),)
$(DEMO_SCREEN_GOALS):
	@:
endif
endif

demo-record:
	@case "$(DEMO_SCREEN)" in \
		left|right|both) ;; \
		*) echo "demo-record: unknown screen '$(DEMO_SCREEN)' (expected: $(SCREENS))" >&2; exit 2 ;; \
	esac; \
	command -v '$(FFMPEG)' >/dev/null || { echo "demo-record: '$(FFMPEG)' not found" >&2; exit 2; }; \
	output='$(OUTPUT)'; \
	mkdir -p "$$(dirname "$$output")"; \
	set --; \
	if [ -n '$(AUDIO)' ]; then set -- -f pulse -i '$(AUDIO)' $(if $(AUDIO_AF),-af '$(AUDIO_AF)') -c:a aac -b:a 160k; fi; \
	echo "demo-record: screen=$(DEMO_SCREEN) offset=$(X_OFFSET)x0 size=$(SIZE) fps=$(FPS) audio=$(or $(AUDIO),off)"; \
	echo "demo-record: writing $$output (press q or Ctrl+C to stop)"; \
	$(FFMPEG) -hide_banner -y \
		-f x11grab -framerate '$(FPS)' -video_size '$(SIZE)' -i '$(DISPLAY)+$(X_OFFSET),0' \
		"$$@" \
		-c:v libx264 -preset veryfast -crf '$(CRF)' -pix_fmt yuv420p \
		-movflags +faststart \
		"$$output"

clean:
	rm -rf build
