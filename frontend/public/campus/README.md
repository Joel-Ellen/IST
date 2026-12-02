# 校方授权三维底图接入说明

监测总览的「校园资产沙盘」默认使用 **示意模型**：由真实资产楼宇/分区数据生成的
three.js 三维体块，附带示意道路、绿地与低多边形树木，并在界面上明确标注“示意模型”。
正式部署时，用校方授权的楼栋轮廓、道路、绿地与高度资料建立 GLB/GLTF 底图，再通过下面的配置接入。

## 1. 放置模型

将校方授权的模型放到静态资源目录（或由校方允许的静态资源服务提供）：

```text
frontend/public/campus/east-campus.glb
```

如果模型包含敏感空间数据，不要提交到仓库；把 `VITE_CAMPUS_MODEL_URL` 指向
校方批准的私有静态资源地址即可（需允许当前站点同源或 CORS 访问）。

模型建议：

- 使用米制单位，Y 轴向上，校园中心接近世界原点；
- 楼栋、地面、道路作为独立对象或可识别节点；
- 对楼栋对象命名（例如 `Library`、`Teaching-Building-3`），便于自动匹配；
- 纹理与材质使用 sRGB 色彩空间；文件尽量控制在可接受的加载体积内。

## 2. 配置环境变量

在 `frontend/.env.local`（不要提交）中设置：

```dotenv
VITE_CAMPUS_MODEL_URL=/campus/east-campus.glb
VITE_CAMPUS_MANIFEST_URL=/campus/campus.manifest.json
```

只设置 `VITE_CAMPUS_MODEL_URL` 时，清单默认读取
`/campus/campus.manifest.json`。未设置模型地址时使用示意模型。

## 3. 楼宇锚点清单

清单把平台里的楼宇名称、模型节点和三维锚点对应起来。`position` 使用与 GLB
相同的模型坐标，表示楼顶标签锚点：

```json
{
  "model": "/campus/east-campus.glb",
  "buildings": [
    { "name": "图书馆", "node": "Library", "position": [12.5, 18.2, 8.4] },
    { "name": "实验楼", "node": "Laboratory", "position": [-24.0, 15.6, 6.8] }
  ]
}
```

- `name` 必须与资产数据里的楼宇名称一致（来自 `/meta/campus` 的 `buildings[].name`）。
- `node` 用于三维点选映射；没有 `node` 时仍可通过标签/区域清单选择楼宇。
- 未在清单里提供锚点的楼宇，会尝试按模型对象名称自动匹配；仍匹配不到时，
  区域清单和详情仍可用，只是三维标签/标记不显示。
- 清单只放楼宇名称与锚点，不放人员、账号或个人数据。

示例见 [campus.manifest.example.json](campus.manifest.example.json)。

## 4. 回退与状态

- 未配置模型：显示“示意模型”，由真实资产数据生成体块。
- 配置模型但加载失败：回退到示意模型，角标提示“授权底图未加载”。
- 底图加载成功：角标显示“校方底图”；没有匹配到锚点时，角标 tooltip 会说明。
- 允许使用 WebGL 的浏览器默认进入三维视图；也可在面板右上角切换“平面”使用
  原有 2.5D SVG 视图。WebGL 不可用时自动回退并提示。

## 5. 验收建议

- 用校方提供的真实底图检查楼栋朝向、道路、绿地与标注是否一致；
- 核对每个楼宇的 `name`/`node`/`position` 与资产数据的对应关系；
- 在 1280×720、1440×900 和移动端检查标签避让、点选和区域清单；
- 确认模型文件与清单不包含未授权数据，并按校方要求管理缓存与访问权限。
