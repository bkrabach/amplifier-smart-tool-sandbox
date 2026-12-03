# Sandbox Computer in 75 seconds

This is the earlier introduction, retained with its original downloads and source.
The website now features the [60-second story](../sizzle-60s/README.md).

A short introduction for people who want to test software, try AI-assisted work
or keep useful test setups without rebuilding them each time.

[Watch or download the captioned video (MP4, 5.7 MB)](https://github.com/bkrabach/amplifier-smart-tool-sandbox/releases/download/v0.21.0/sandbox-computer-sizzle-75s-1080p.mp4)

[![Sandbox Computer: a fresh computer for your next experiment](poster.webp)](https://github.com/bkrabach/amplifier-smart-tool-sandbox/releases/download/v0.21.0/sandbox-computer-sizzle-75s-1080p.mp4)

[Watch the current film on the project website](https://bkrabach.github.io/amplifier-smart-tool-sandbox/#intro-video) ·
[Full text version with visual notes](transcript.md)

## Share it

The video is 75 seconds, 1920 × 1080, with narration, original instrumental music
and visible English captions. It plays without sound too. The MP4 uses standard
H.264 video and AAC audio for ordinary browsers, phones and presentation software.

- [English subtitles](captions.en.srt)
- [Narration transcript](narration.txt)
- [Suggested sharing text](share.txt)
- [Editable production package](https://github.com/bkrabach/amplifier-smart-tool-sandbox/releases/download/v0.21.0/sandbox-computer-sizzle-source.zip)
- [Explore the tool](https://bkrabach.github.io/amplifier-smart-tool-sandbox/)

## What the story covers

The reel starts with a first-install problem: software that works on a familiar
computer can fail on a clean one. It then introduces separate test desktops,
clean versus prepared starting images, bounded AI experiments, retained failures,
reusable setups and saved running sessions where supported.

The current tool is an **early command-line preview**. The reel names supported
setups and labels workflow illustrations. AI task coverage is prepared Linux;
saved sessions require a compatible supporting path. Windows Sandbox closes
without preserving a saved session. Hardware, OS media and engine terms apply;
AI services may charge separately. See [all options](../../docs/options.md).

The claims reflect the dated 0.21 preview evidence. Producing this reel did not
add another operating-system or security qualification result.

## Production source and credits

[story.json](story.json) contains the scene order, narration and visible scope
notes. The downloadable source package includes editable rendering/audio scripts,
the scene inputs, a lossless audio mix and separate narration/music stems.
It can render from the included mix without using a speech service or downloading
an AI model. Re-generating narration optionally uses locally run Kokoro.

- **macOS still:** the existing project qualification image in
  [site/assets](../../site/assets/README.md). Apple UI and wallpaper belong to Apple.
- **Ubuntu still:** a logged-in desktop frame from the project's recorded,
  visually reviewed Ubuntu desktop checks; see
  [measurement evidence](../../docs/verification/measurements.json).
- **Windows Sandbox still:** a captured Windows Sandbox guest window from the
  renewed managed desktop checks; see
  [Windows evidence](../../docs/verification/windows-renewed.json). No host desktop,
  credentials or private control addresses are included.
- **Typography:** Atkinson Hyperlegible Next, SIL Open Font License;
  [license](../../site/assets/OFL.txt).
- **Narration:** a stock synthetic Kokoro voice (`af_heart`), generated locally;
  [Kokoro model](https://huggingface.co/hexgrad/Kokoro-82M) (Apache 2.0),
  [kokoro-onnx](https://github.com/thewh1teagle/kokoro-onnx) (MIT). No person's voice
  was cloned for this reel.
- **Music and motion graphics:** original synthesized composition and project
  artwork created for this reel. No stock song is included.

Operating-system names, UI and trademarks belong to their respective owners.
This is an independent project; these images document observed test workflows.
