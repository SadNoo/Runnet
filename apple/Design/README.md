# 图标源文件

| 文件 | 用途 | 导出到 |
|---|---|---|
| `AppIcon.svg` | App 图标（1024×1024 画布，白色圆角底 + 三条渐变波浪 + 划过的四角星） | `App/Assets.xcassets/AppIcon.appiconset`（16–512pt，@1x/@2x） |
| `MenuBarIcon.svg` | 菜单栏图标，已连接（18×18pt，单色模板图） | `App/Assets.xcassets/MenuBarIcon.imageset` |
| `MenuBarIconOff.svg` | 菜单栏图标，未连接（同上，45% 透明度） | `App/Assets.xcassets/MenuBarIconOff.imageset` |

修改 SVG 后需要重新导出 PNG，例如用 librsvg：

```bash
brew install librsvg
for s in 16 32 128 256 512; do
  rsvg-convert -w $s -h $s AppIcon.svg -o ../App/Assets.xcassets/AppIcon.appiconset/icon_${s}x${s}.png
  rsvg-convert -w $((s*2)) -h $((s*2)) AppIcon.svg -o ../App/Assets.xcassets/AppIcon.appiconset/icon_${s}x${s}@2x.png
done
for n in MenuBarIcon MenuBarIconOff; do
  rsvg-convert -w 18 -h 18 $n.svg -o ../App/Assets.xcassets/$n.imageset/$n.png
  rsvg-convert -w 36 -h 36 $n.svg -o ../App/Assets.xcassets/$n.imageset/$n@2x.png
done
```

图标为本项目原创，随项目以 MIT 许可证发布。
