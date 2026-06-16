# StegoLab Suite

Образовательный Python-набор для экспериментов со стеганографией и скрытыми каналами.

Этот репозиторий объединяет несколько лабораторных по информационной безопасности в аккуратный showcase-проект для портфолио. Внутри есть классические методы сокрытия данных, метрики качества изображений, GUI-демо на Tkinter и офлайн-анализ скрытого канала через PCAP.

## Возможности

- Текстовая стеганография через серии пробелов: CLI и GUI.
- LSB-встраивание в BMP с перестановкой каналов по ключу.
- Метод Коха-Жао на DCT-блоках для растровых изображений.
- JPEG-ориентированный вариант workflow Коха-Жао.
- Офлайн-эксперименты со скрытым каналом в IPv4 через PCAP-файлы.
- Метрики качества изображений: MD, AD, NAD, MSE, NMSE, SNR, L2, IF, NC, CQ, SC, PSNR.
- Минимальные учебные сообщения в `examples/`.

## Структура

```text
src/stego_lab/
  text_whitespace/    Текстовая стеганография через пробелы
  lsb_bmp/            LSB-встраивание и извлечение для BMP
  koch_zhao/          Метод Коха-Жао для растровых изображений
  jpeg_koch_zhao/     JPEG-ориентированный DCT-workflow
  ip_covert/          Офлайн-инструменты IPv4 covert channel
  metrics/            Общие метрики качества изображений
examples/
  messages/           Минимальные сообщения для примеров
  text/               Текстовый контейнер
docs/
  algorithms.md       Краткий обзор алгоритмов
  ethics.md           Дисклеймер по учебному использованию
```

## Установка

```bash
python -m venv .venv
python -m pip install -U pip
python -m pip install -r requirements.txt
```

Для GUI-демо нужен Tkinter. Во многих сборках Python он уже есть, но в некоторых Linux-системах его нужно установить отдельно.

## Запуск

У текстовой стеганографии есть CLI:

```bash
python -m stego_lab.text_whitespace.main analyze -f examples/text/container.txt --json
python -m stego_lab.text_whitespace.main encrypt -m examples/messages/secret.txt -c examples/text/container.txt -o out/text_stego.txt
python -m stego_lab.text_whitespace.main decrypt -s out/text_stego.txt -o out/recovered_secret.txt
```

GUI-точки входа:

```bash
python -m stego_lab.text_whitespace.main gui
python -m stego_lab.lsb_bmp.main
python -m stego_lab.koch_zhao.main
python -m stego_lab.jpeg_koch_zhao.main
python -m stego_lab.ip_covert.main
```

Для image-демо лучше добавить свои небольшие BMP/JPEG/PNG-файлы с понятной лицензией в `examples/`. Сгенерированные stego-файлы и PCAP намеренно игнорируются Git.

## Дисклеймер

Проект предназначен для учебных задач, портфолио и контролируемой лабораторной среды. Модуль IP covert channel работает с офлайн PCAP-файлами и не должен использоваться для передачи скрытых данных в чужих сетях. Подробнее: `docs/ethics.md`.

