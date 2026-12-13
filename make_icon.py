from PIL import Image

# Image ko 'sniffer_icon.png' ke naam se save kar ke run karein:
img = Image.open("b92f0a-4-backup.jpg")
img.save("sniffer_icon.ico", format="ICO", sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)])
print("sniffer_icon.ico successfully created!")