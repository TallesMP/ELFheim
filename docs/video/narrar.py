import asyncio
import importlib.util
import json
from pathlib import Path
import subprocess
import ctypes
import wave
import espeakng_loader

LIB = espeakng_loader.load_library()
RATE = LIB.espeak_Initialize(2, 0, str(espeakng_loader.get_data_path()).encode(), 0)
LIB.espeak_SetVoiceByName(b'pt-br')
LIB.espeak_SetParameter(1, 155, 0)
SAMPLES = []
CALLBACK = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.POINTER(ctypes.c_short), ctypes.c_int, ctypes.c_void_p)


@CALLBACK
def receive(wav, count, events):
    if wav and count:
        SAMPLES.append(ctypes.string_at(wav, count * 2))
    return 0


LIB.espeak_SetSynthCallback(receive)


def speak(text, path):
    SAMPLES.clear()
    data = text.encode('utf-8') + b'\0'
    LIB.espeak_Synth(data, len(data), 0, 1, 0, 1, None, None)
    LIB.espeak_Synchronize()
    with wave.open(str(path), 'wb') as f:
        f.setnchannels(1)
        f.setsampwidth(2)
        f.setframerate(RATE)
        f.writeframes(b''.join(SAMPLES))

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('render', ROOT / 'render.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def run(args):
    subprocess.run(args, check=True)


def stamp(t):
    ms = round(t * 1000)
    return f'{ms // 3600000:02d}:{ms // 60000 % 60:02d}:{ms // 1000 % 60:02d},{ms % 1000:03d}'


async def main():
    voice_dir = ROOT / 'narracao'
    voice_dir.mkdir(exist_ok=True)
    durations = []
    texts = []
    for i, scene in enumerate(module.SCENES):
        text = scene[1] + '. ' + scene[4]
        if i not in [1, 2, 4, 18]:
            text += ' ' + scene[5]
        text = text.replace('ELFheim', 'Élf raim').replace('gen-license', 'gen láicense').replace('protect', 'protéct').replace('x1', 'xis um').replace('0755', 'zero, sete, cinco, cinco').replace('SHA-256', 'chá duzentos e cinquenta e seis').replace('XOR', 'ou exclusivo').replace('STUB', 'stâb')
        path = voice_dir / f'voz-{i:02d}.wav'
        if not path.exists():
            speak(text, path)
        info = json.loads(subprocess.check_output(['ffprobe', '-v', 'error', '-show_format', '-of', 'json', str(path)]))
        durations.append(max(12.0, float(info['format']['duration']) + 1.2))
        texts.append(text)
        print(f'Voz {i + 1}/19: {durations[-1]:.1f}s', flush=True)
    subs = []
    offset = 0.0
    parts = []
    for i, duration in enumerate(durations):
        dest = voice_dir / f'cena-{i:02d}.mp4'
        run(['ffmpeg', '-y', '-loglevel', 'error', '-ss', str(i * 12), '-t', '12', '-i', str(ROOT / 'elfheim-fluxo-de-protecao.mp4'), '-i', str(voice_dir / f'voz-{i:02d}.wav'), '-filter_complex', f'[0:v]setpts={duration / 12}*PTS,fps=24[v];[1:a]adelay=350:all=1,apad[a]', '-map', '[v]', '-map', '[a]', '-t', str(duration), '-c:v', 'libx264', '-preset', 'veryfast', '-crf', '21', '-pix_fmt', 'yuv420p', '-c:a', 'aac', '-b:a', '128k', str(dest)])
        parts.append(f"file '{dest.name}'")
        subs.append(f'{i + 1}\n{stamp(offset)} --> {stamp(offset + duration)}\n{module.SCENES[i][4]}\n')
        offset += duration
        print(f'Sincronização {i + 1}/19', flush=True)
    (voice_dir / 'partes.txt').write_text('\n'.join(parts), encoding='utf-8')
    (ROOT / 'legendas-narrado.srt').write_text('\n'.join(subs), encoding='utf-8')
    run(['ffmpeg', '-y', '-loglevel', 'error', '-f', 'concat', '-safe', '0', '-i', str(voice_dir / 'partes.txt'), '-i', str(ROOT / 'legendas-narrado.srt'), '-map', '0:v', '-map', '0:a', '-map', '1:s', '-c:v', 'copy', '-c:a', 'copy', '-c:s', 'mov_text', '-metadata:s:a:0', 'language=por', '-metadata:s:s:0', 'language=por', '-movflags', '+faststart', str(ROOT / 'elfheim-fluxo-de-protecao-narrado.mp4')])
    print(f'Concluído: {offset:.1f} segundos', flush=True)


if __name__ == '__main__':
    asyncio.run(main())
