/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** 校方授权三维底图（GLB/GLTF）；为空时使用资产数据生成的示意模型。 */
  readonly VITE_CAMPUS_MODEL_URL?: string;
  /** 楼宇锚点清单；留空时尝试 /campus/campus.manifest.json。 */
  readonly VITE_CAMPUS_MANIFEST_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
