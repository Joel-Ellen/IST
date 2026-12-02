import { useEffect, useRef, useState } from 'react';
import { Button } from 'antd';
import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import { CSS2DObject, CSS2DRenderer } from 'three/examples/jsm/renderers/CSS2DRenderer.js';
import type { Building } from './CampusSandbox';

export type SceneStatus = 'loading' | 'procedural' | 'authorized' | 'fallback' | 'unavailable';

type ManifestBuilding = {
  name: string;
  node?: string;
  position?: [number, number, number];
};

type CampusManifest = {
  model?: string;
  buildings?: ManifestBuilding[];
};

type BuildingObject = {
  group: THREE.Group;
  bodyMaterial: THREE.MeshStandardMaterial;
  baseColor: string;
  roofMaterial: THREE.MeshStandardMaterial;
  roofColor: THREE.Color;
  outline: THREE.LineLoop;
  outlineMaterial: THREE.LineBasicMaterial;
  width: number;
  depth: number;
  plate: THREE.MeshBasicMaterial;
  labelEl: HTMLDivElement;
  markerEls: HTMLDivElement[];
};

type AnchorObject = {
  labelEl: HTMLDivElement;
  markerEls: HTMLDivElement[];
};

const HOVER_COLOR = '#e2e8f0';
const SELECTED_COLOR = '#bfdbfe';
const SELECTED_ROOF = new THREE.Color('#93c5fd');

function markerText(count: number): string {
  return count > 99 ? '99+' : String(count);
}

type BuildingModel = {
  group: THREE.Group;
  bodyMaterial: THREE.MeshStandardMaterial;
  baseColor: string;
  roofMaterial: THREE.MeshStandardMaterial;
  outline: THREE.LineLoop;
  outlineMaterial: THREE.LineBasicMaterial;
  roofColor: THREE.Color;
  topY: number;
  eaveY: number;
};

function createBuildingModel(building: Building, width: number, depth: number, height: number): BuildingModel {
  const group = new THREE.Group();
  let baseColor = '#d7dee8';
  const bodyMaterial = new THREE.MeshStandardMaterial({ color: baseColor, roughness: 0.66, metalness: 0.06 });
  const roofColor = new THREE.Color(building.color).lerp(new THREE.Color('#cbd5e1'), 0.45);
  const roofMaterial = new THREE.MeshStandardMaterial({ color: roofColor, roughness: 0.55, metalness: 0.08 });
  const windowMaterial = new THREE.MeshStandardMaterial({
    color: '#102a44',
    emissive: '#1d4ed8',
    emissiveIntensity: 0.22,
    roughness: 0.24,
    metalness: 0.38,
  });
  const detailMaterial = new THREE.MeshStandardMaterial({ color: '#b8c4d1', roughness: 0.72, metalness: 0.08 });

  const addBox = (material: THREE.Material, w: number, h: number, d: number, x: number, y: number, z: number) => {
    const mesh = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), material);
    mesh.position.set(x, y, z);
    mesh.castShadow = true;
    mesh.receiveShadow = true;
    group.add(mesh);
    return mesh;
  };

  const addBand = (w: number, d: number, y: number, bandHeight = 0.36, centerX = 0, centerZ = 0) => {
    const h = Math.min(bandHeight, Math.max(height * 0.045, 0.18));
    addBox(windowMaterial, w * 0.84, h, 0.12, centerX, y, centerZ + d / 2 + 0.07);
    addBox(windowMaterial, w * 0.84, h, 0.12, centerX, y, centerZ - d / 2 - 0.07);
    addBox(windowMaterial, 0.12, h, d * 0.84, centerX + w / 2 + 0.07, y, centerZ);
    addBox(windowMaterial, 0.12, h, d * 0.84, centerX - w / 2 - 0.07, y, centerZ);
  };

  const addParapet = (w: number, d: number, y: number) => {
    const thickness = 0.2;
    const parapetHeight = 0.46;
    addBox(detailMaterial, w, parapetHeight, thickness, 0, y + parapetHeight / 2, d / 2 - thickness / 2);
    addBox(detailMaterial, w, parapetHeight, thickness, 0, y + parapetHeight / 2, -d / 2 + thickness / 2);
    addBox(detailMaterial, thickness, parapetHeight, Math.max(d - thickness * 2, 0.2), w / 2 - thickness / 2, y + parapetHeight / 2, 0);
    addBox(detailMaterial, thickness, parapetHeight, Math.max(d - thickness * 2, 0.2), -w / 2 + thickness / 2, y + parapetHeight / 2, 0);
  };

  const addEntrance = (w: number, d: number, baseY: number) => {
    const canopyY = Math.max(baseY + 1.1, 2.2);
    addBox(detailMaterial, w * 0.4, 0.2, 2.3, 0, canopyY, d / 2 + 1.05);
    addBox(detailMaterial, 0.16, canopyY, 0.16, -w * 0.17, canopyY / 2, d / 2 + 1.95);
    addBox(detailMaterial, 0.16, canopyY, 0.16, w * 0.17, canopyY / 2, d / 2 + 1.95);
    addBox(windowMaterial, w * 0.3, Math.max(canopyY * 0.72, 1.2), 0.12, 0, Math.max(canopyY * 0.36, 0.6), d / 2 + 0.02);
  };

  const addUnit = (x: number, z: number, y: number) => {
    addBox(detailMaterial, 1.8, 0.72, 1.15, x, y + 0.36, z);
    const fan = new THREE.Mesh(new THREE.CylinderGeometry(0.42, 0.42, 0.1, 12), detailMaterial);
    fan.position.set(x, y + 0.76, z);
    fan.castShadow = true;
    group.add(fan);
  };

  const outlineMaterial = new THREE.LineBasicMaterial({ color: '#3b82f6', transparent: true, opacity: 0.3 });
  const addOutline = (w: number, d: number, y: number) => {
    const outline = new THREE.LineLoop(
      new THREE.BufferGeometry().setFromPoints([
        new THREE.Vector3(-w / 2, 0, -d / 2),
        new THREE.Vector3(w / 2, 0, -d / 2),
        new THREE.Vector3(w / 2, 0, d / 2),
        new THREE.Vector3(-w / 2, 0, d / 2),
      ]),
      outlineMaterial,
    );
    outline.position.y = y;
    group.add(outline);
    return outline;
  };

  const name = building.name;
  let outline: THREE.LineLoop;
  let topY = height + 0.5;
  let eaveY = height;

  if (name.includes('图书馆')) {
    const baseH = height * 0.26;
    const towerW = width * 0.54;
    const towerD = depth * 0.64;
    const towerH = height * 0.74;
    const roofH = height * 0.17;
    addBox(bodyMaterial, width, baseH, depth, 0, baseH / 2, 0);
    addBox(bodyMaterial, towerW, towerH, towerD, 0, baseH + towerH / 2, 0);
    for (let i = 1; i <= 4; i += 1) addBand(towerW, towerD, baseH + towerH * (i / 5), 0.46);
    const shape = new THREE.Shape();
    shape.moveTo(-towerW / 2, 0);
    shape.lineTo(towerW / 2, 0);
    shape.lineTo(0, roofH);
    shape.closePath();
    const gable = new THREE.Mesh(
      new THREE.ExtrudeGeometry(shape, { depth: towerD, bevelEnabled: false }),
      roofMaterial,
    );
    gable.position.set(0, height, -towerD / 2);
    gable.castShadow = true;
    group.add(gable);
    addBox(detailMaterial, width * 0.54, 0.2, 0.7, 0, 0.1, depth / 2 + 0.75);
    addBox(detailMaterial, width * 0.44, 0.2, 0.6, 0, 0.3, depth / 2 + 0.6);
    addEntrance(width, depth, baseH);
    outline = addOutline(towerW, towerD, height + 0.02);
    topY = height + roofH;
    eaveY = height;
  } else if (name.includes('实验')) {
    const barH = height * 0.9;
    const barW = width * 0.36;
    const barD = depth * 0.86;
    addBox(bodyMaterial, barW, barH, barD, -width * 0.24, barH / 2, 0);
    addBox(bodyMaterial, barW, barH, barD, width * 0.24, barH / 2, 0);
    addBox(bodyMaterial, width * 0.84, height * 0.46, depth * 0.26, 0, height * 0.23, -depth * 0.32);
    for (let i = 1; i <= 3; i += 1) {
      addBand(barW, barD, barH * (i / 4), 0.34, -width * 0.24, 0);
      addBand(barW, barD, barH * (i / 4), 0.34, width * 0.24, 0);
    }
    addUnit(-width * 0.24, 0, barH + 0.02);
    addUnit(width * 0.24, 0, barH + 0.02);
    addUnit(0, -depth * 0.32, height * 0.46 + 0.02);
    addEntrance(width, depth, height * 0.3);
    outline = addOutline(width * 0.92, depth * 0.94, barH + 0.02);
    topY = barH + 0.8;
    eaveY = barH;
  } else if (name.includes('数据中心') || name.includes('机房')) {
    baseColor = '#c3ccd8';
    bodyMaterial.color.set(baseColor);
    const bodyH = height * 0.8;
    addBox(bodyMaterial, width, bodyH, depth, 0, bodyH / 2, 0);
    addBand(width, depth, bodyH * 0.35, 0.2);
    addBand(width, depth, bodyH * 0.68, 0.2);
    addParapet(width, depth, bodyH);
    addUnit(-width * 0.24, 0, bodyH + 0.46);
    addUnit(0, 0, bodyH + 0.46);
    addUnit(width * 0.24, 0, bodyH + 0.46);
    const mast = new THREE.Mesh(new THREE.CylinderGeometry(0.07, 0.07, 2.8, 6), detailMaterial);
    mast.position.set(width * 0.36, bodyH + 1.4, -depth * 0.28);
    mast.castShadow = true;
    group.add(mast);
    addEntrance(width, depth, 0);
    outline = addOutline(width, depth, bodyH + 0.46);
    topY = bodyH + 2.8;
    eaveY = bodyH + 0.46;
  } else if (name.includes('宿舍')) {
    addBox(bodyMaterial, width, height, depth, 0, height / 2, 0);
    for (let i = 1; i <= 4; i += 1) addBand(width, depth, height * (i / 5), 0.32);
    addParapet(width, depth, height);
    for (let row = 1; row <= 3; row += 1) {
      const y = height * (row / 4);
      for (let column = -1; column <= 1; column += 1) {
        const x = column * width * 0.26;
        addBox(detailMaterial, width * 0.16, 0.16, 1.0, x, y, depth / 2 + 0.5);
        addBox(detailMaterial, width * 0.16, 0.46, 0.08, x, y + 0.3, depth / 2 + 0.98);
      }
    }
    addEntrance(width, depth, 0);
    outline = addOutline(width, depth, height + 0.46);
    topY = height + 0.46;
    eaveY = height + 0.46;
  } else if (name.includes('食堂') || name.includes('餐厅')) {
    const bodyH = height * 0.7;
    addBox(bodyMaterial, width, bodyH, depth, 0, bodyH / 2, 0);
    addBox(detailMaterial, width * 1.12, 0.28, depth * 1.12, 0, bodyH + 0.14, 0);
    for (let i = -1; i <= 1; i += 1) {
      addBox(windowMaterial, width * 0.18, 0.14, depth * 0.34, i * width * 0.3, bodyH + 0.32, 0);
    }
    for (let i = 1; i <= 2; i += 1) addBand(width, depth, bodyH * (i / 3), 0.3);
    addEntrance(width, depth, 0);
    outline = addOutline(width * 1.12, depth * 1.12, bodyH + 0.28);
    topY = bodyH + 0.28;
    eaveY = bodyH + 0.28;
  } else if (name.includes('体育馆') || name.includes('体育')) {
    const bodyH = height * 0.5;
    addBox(bodyMaterial, width, bodyH, depth, 0, bodyH / 2, 0);
    const shape = new THREE.Shape();
    shape.moveTo(-width / 2, 0);
    shape.lineTo(width / 2, 0);
    shape.absarc(0, 0, width / 2, 0, Math.PI, false);
    const barrel = new THREE.ExtrudeGeometry(shape, { depth, bevelEnabled: false });
    barrel.scale(1, 0.34, 1);
    barrel.translate(0, bodyH, -depth / 2);
    const roof = new THREE.Mesh(barrel, roofMaterial);
    roof.castShadow = true;
    group.add(roof);
    for (let i = 1; i <= 2; i += 1) addBand(width, depth, bodyH * (i / 3), 0.3);
    addEntrance(width, depth, 0);
    outline = addOutline(width, depth, bodyH + 0.02);
    topY = bodyH + (width / 2) * 0.34;
    eaveY = bodyH;
  } else if (name.includes('校门') || name.includes('大门')) {
    const pillarH = height * 0.9;
    addBox(bodyMaterial, width * 0.16, pillarH, depth * 0.42, -width * 0.38, pillarH / 2, 0);
    addBox(bodyMaterial, width * 0.16, pillarH, depth * 0.42, width * 0.38, pillarH / 2, 0);
    addBox(detailMaterial, width * 0.92, 0.5, depth * 0.38, 0, pillarH + 0.25, 0);
    addBox(detailMaterial, width * 0.58, 1.0, 0.3, 0, 0.5, depth * 0.12);
    outline = addOutline(width * 0.92, depth * 0.38, pillarH + 0.5);
    topY = pillarH + 0.5;
    eaveY = topY;
  } else {
    const baseH = height * 0.2;
    const towerW = width * 0.84;
    const towerD = depth * 0.84;
    const towerH = height * 0.8;
    addBox(bodyMaterial, width, baseH, depth, 0, baseH / 2, 0);
    addBox(bodyMaterial, towerW, towerH, towerD, 0, baseH + towerH / 2, 0);
    for (let i = 1; i <= 3; i += 1) addBand(towerW, towerD, baseH + towerH * (i / 4), 0.38);
    addParapet(towerW, towerD, height);
    addEntrance(width, depth, baseH);
    addUnit(towerW * 0.2, towerD * 0.12, height + 0.46);
    outline = addOutline(towerW, towerD, height + 0.46);
    topY = height + 0.46;
    eaveY = height + 0.46;
  }

  return { group, bodyMaterial, baseColor, roofMaterial, outline, outlineMaterial, roofColor, topY, eaveY };
}

class CampusSceneController {
  private readonly container: HTMLElement;
  private readonly onSelect: (name: string) => void;
  private readonly onStatus: (status: SceneStatus, detail?: string) => void;
  private readonly renderer: THREE.WebGLRenderer;
  private readonly labelRenderer: CSS2DRenderer;
  private readonly scene: THREE.Scene;
  private readonly camera: THREE.PerspectiveCamera;
  private readonly controls: OrbitControls;
  private readonly raycaster = new THREE.Raycaster();
  private readonly pointer = new THREE.Vector2();
  private readonly dataGroup = new THREE.Group();
  private readonly modelGroup = new THREE.Group();
  private anchorGroup = new THREE.Group();
  private readonly buildingObjects = new Map<string, BuildingObject>();
  private readonly anchors = new Map<string, AnchorObject>();
  private readonly anchorPositions = new Map<string, THREE.Vector3>();
  private readonly nodeToBuilding = new Map<string, string>();
  private readonly selectionRing: THREE.Mesh;
  private readonly compass: HTMLDivElement;
  private readonly compassNeedle: HTMLSpanElement;
  private readonly resizeObserver: ResizeObserver;
  private buildings: Building[] = [];
  private selectedName?: string;
  private hoveredName?: string;
  private authorized = false;
  private modelPending = false;
  private manifest?: CampusManifest;
  private hasFitted = false;
  private disposed = false;
  private drag: { down: boolean; moved: boolean; x: number; y: number } = { down: false, moved: false, x: 0, y: 0 };
  private readonly onPointerDown: (event: PointerEvent) => void;
  private readonly onPointerMove: (event: PointerEvent) => void;
  private readonly onPointerUp: (event: PointerEvent) => void;
  private readonly onPointerLeave: () => void;

  constructor(container: HTMLElement, options: {
    onSelect: (name: string) => void;
    onStatus: (status: SceneStatus, detail?: string) => void;
  }) {
    this.container = container;
    this.onSelect = options.onSelect;
    this.onStatus = options.onStatus;

    this.renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: 'high-performance' });
    this.renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    this.renderer.setClearColor(0x0b1626, 1);
    this.renderer.outputColorSpace = THREE.SRGBColorSpace;
    this.renderer.toneMapping = THREE.ACESFilmicToneMapping;
    this.renderer.toneMappingExposure = 1.05;
    this.renderer.shadowMap.enabled = true;
    this.renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    this.renderer.domElement.style.position = 'absolute';
    this.renderer.domElement.style.inset = '0';
    this.renderer.domElement.style.zIndex = '0';
    this.renderer.domElement.style.display = 'block';
    this.renderer.domElement.style.width = '100%';
    this.renderer.domElement.style.height = '100%';
    this.renderer.domElement.setAttribute('aria-hidden', 'true');
    container.appendChild(this.renderer.domElement);

    this.labelRenderer = new CSS2DRenderer();
    this.labelRenderer.domElement.style.position = 'absolute';
    this.labelRenderer.domElement.style.inset = '0';
    this.labelRenderer.domElement.style.zIndex = '1';
    this.labelRenderer.domElement.style.pointerEvents = 'none';
    container.appendChild(this.labelRenderer.domElement);

    this.scene = new THREE.Scene();
    this.scene.background = new THREE.Color('#0b1626');
    this.scene.fog = new THREE.Fog('#0b1626', 260, 620);

    this.camera = new THREE.PerspectiveCamera(42, 1, 0.1, 2000);
    this.camera.position.set(120, 90, 120);

    this.controls = new OrbitControls(this.camera, this.renderer.domElement);
    this.controls.enableDamping = true;
    this.controls.dampingFactor = 0.08;
    this.controls.minDistance = 30;
    this.controls.maxDistance = 460;
    this.controls.maxPolarAngle = Math.PI / 2.05;
    this.controls.target.set(0, 0, 0);

    const hemisphere = new THREE.HemisphereLight('#cfe3ff', '#0b1626', 1.35);
    this.scene.add(hemisphere);
    const ambient = new THREE.AmbientLight('#93c5fd', 0.3);
    this.scene.add(ambient);
    const directional = new THREE.DirectionalLight('#ffffff', 2.5);
    directional.position.set(90, 140, 80);
    directional.castShadow = true;
    directional.shadow.mapSize.set(2048, 2048);
    directional.shadow.camera.left = -140;
    directional.shadow.camera.right = 140;
    directional.shadow.camera.top = 140;
    directional.shadow.camera.bottom = -140;
    directional.shadow.camera.near = 1;
    directional.shadow.camera.far = 420;
    directional.shadow.bias = -0.0004;
    this.scene.add(directional);

    this.scene.add(this.dataGroup);
    this.scene.add(this.modelGroup);
    this.scene.add(this.anchorGroup);

    this.selectionRing = new THREE.Mesh(
      new THREE.RingGeometry(0.92, 1, 64),
      new THREE.MeshBasicMaterial({ color: '#60a5fa', transparent: true, opacity: 0.55, side: THREE.DoubleSide, depthWrite: false }),
    );
    this.selectionRing.rotation.x = -Math.PI / 2;
    this.selectionRing.position.y = 0.03;
    this.selectionRing.visible = false;
    this.scene.add(this.selectionRing);

    this.compass = document.createElement('div');
    this.compass.className = 'campus-3d-compass';
    this.compass.setAttribute('aria-hidden', 'true');
    this.compassNeedle = document.createElement('span');
    this.compassNeedle.className = 'campus-3d-needle';
    this.compassNeedle.textContent = '↑';
    const north = document.createElement('small');
    north.textContent = '北';
    this.compass.append(this.compassNeedle, north);
    container.appendChild(this.compass);

    this.resizeObserver = new ResizeObserver(() => this.resize());
    this.resizeObserver.observe(container);
    this.resize();

    this.onPointerDown = (event) => {
      if (event.button !== 0) return;
      this.drag = { down: true, moved: false, x: event.clientX, y: event.clientY };
    };
    this.onPointerMove = (event) => {
      if (this.drag.down) {
        if (Math.abs(event.clientX - this.drag.x) + Math.abs(event.clientY - this.drag.y) > 4) this.drag.moved = true;
        return;
      }
      const name = this.pickName(event);
      if (name !== this.hoveredName) {
        this.hoveredName = name;
        this.applyStyles();
        this.renderer.domElement.style.cursor = name ? 'pointer' : 'grab';
      }
    };
    this.onPointerUp = (event) => {
      const clicked = this.drag.down && !this.drag.moved;
      this.drag.down = false;
      if (!clicked) return;
      const name = this.pickName(event);
      if (name) this.onSelect(name);
    };
    this.onPointerLeave = () => {
      this.drag.down = false;
      if (this.hoveredName) {
        this.hoveredName = undefined;
        this.applyStyles();
        this.renderer.domElement.style.cursor = 'grab';
      }
    };
    this.renderer.domElement.addEventListener('pointerdown', this.onPointerDown);
    this.renderer.domElement.addEventListener('pointermove', this.onPointerMove);
    this.renderer.domElement.addEventListener('pointerup', this.onPointerUp);
    this.renderer.domElement.addEventListener('pointerleave', this.onPointerLeave);

    this.renderer.setAnimationLoop(() => {
      this.controls.update();
      this.compassNeedle.style.transform = `rotate(${this.controls.getAzimuthalAngle()}rad)`;
      this.renderer.render(this.scene, this.camera);
      this.labelRenderer.render(this.scene, this.camera);
    });

    this.onStatus('loading');
    void this.loadAuthorizedOrProcedural();
  }

  private resize(): void {
    const width = this.container.clientWidth;
    const height = this.container.clientHeight;
    if (!width || !height) return;
    this.renderer.setSize(width, height, false);
    this.labelRenderer.setSize(width, height);
    this.camera.aspect = width / height;
    this.camera.updateProjectionMatrix();
  }

  setBuildings(buildings: Building[]): void {
    if (this.disposed) return;
    this.buildings = buildings;
    if (this.authorized) {
      this.buildAnchors(this.manifest);
    } else {
      this.buildProcedural();
    }
  }

  setSelected(name?: string): void {
    if (this.disposed) return;
    this.selectedName = name;
    this.applyStyles();
  }

  resetView(): void {
    this.fitCamera();
  }

  topView(): void {
    const target = this.controls.target;
    const distance = Math.max(this.camera.position.distanceTo(target), 40);
    this.camera.position.set(target.x, target.y + distance, target.z + 0.001);
    this.controls.update();
  }

  dispose(): void {
    this.disposed = true;
    this.renderer.setAnimationLoop(null);
    this.resizeObserver.disconnect();
    this.renderer.domElement.removeEventListener('pointerdown', this.onPointerDown);
    this.renderer.domElement.removeEventListener('pointermove', this.onPointerMove);
    this.renderer.domElement.removeEventListener('pointerup', this.onPointerUp);
    this.renderer.domElement.removeEventListener('pointerleave', this.onPointerLeave);
    this.controls.dispose();
    this.disposeGroup(this.dataGroup);
    this.disposeGroup(this.modelGroup);
    this.disposeGroup(this.anchorGroup);
    this.scene.remove(this.selectionRing);
    this.selectionRing.geometry.dispose();
    (this.selectionRing.material as THREE.Material).dispose();
    this.compass.remove();
    this.scene.clear();
    this.renderer.dispose();
    this.renderer.domElement.remove();
    this.labelRenderer.domElement.remove();
  }

  private async loadAuthorizedOrProcedural(): Promise<void> {
    const url = import.meta.env.VITE_CAMPUS_MODEL_URL;
    if (this.disposed) return;
    if (!url) {
      this.modelPending = false;
      this.onStatus('procedural');
      return;
    }
    this.modelPending = true;
    this.onStatus('loading', '正在加载校方授权底图');
    try {
      const manifest = await this.loadManifest();
      this.manifest = manifest;
      const { GLTFLoader } = await import('three/examples/jsm/loaders/GLTFLoader.js');
      const loader = new GLTFLoader();
      const gltf = await loader.loadAsync(url);
      if (this.disposed) {
        this.disposeGroup(gltf.scene);
        return;
      }
      const model = gltf.scene;
      model.traverse((object) => {
        if (object instanceof THREE.Mesh) {
          object.castShadow = true;
          object.receiveShadow = true;
        }
      });
      this.modelGroup.add(model);
      this.authorized = true;
      this.modelPending = false;
      this.scene.remove(this.dataGroup);
      this.disposeGroup(this.dataGroup);
      this.buildingObjects.clear();
      this.buildAnchors(manifest);
      this.fitCamera();
      this.onStatus('authorized', this.anchors.size ? undefined : '底图已加载，但清单未匹配到楼宇锚点');
    } catch {
      if (this.disposed) return;
      this.modelPending = false;
      this.onStatus('fallback', '授权底图加载失败，已回退为示意模型');
      if (!this.buildingObjects.size) this.buildProcedural();
    }
  }

  private async loadManifest(): Promise<CampusManifest | undefined> {
    const url = import.meta.env.VITE_CAMPUS_MANIFEST_URL ?? '/campus/campus.manifest.json';
    try {
      const response = await fetch(url, { credentials: 'same-origin' });
      if (!response.ok) return undefined;
      return await response.json() as CampusManifest;
    } catch {
      return undefined;
    }
  }

  private buildEnvironment(group: THREE.Group): void {
    const roadMaterial = new THREE.MeshStandardMaterial({ color: '#16243a', roughness: 0.95, metalness: 0.05 });
    for (const z of [-9.9, 27.9]) {
      const road = new THREE.Mesh(new THREE.PlaneGeometry(190, 5.2), roadMaterial);
      road.rotation.x = -Math.PI / 2;
      road.position.set(0, 0.012, z);
      road.receiveShadow = true;
      group.add(road);
      this.addDashedLine(group, [new THREE.Vector3(-92, 0.03, z), new THREE.Vector3(92, 0.03, z)]);
    }
    for (const x of [-39.6, 3.6, 46.8]) {
      const road = new THREE.Mesh(new THREE.PlaneGeometry(5.2, 140), roadMaterial);
      road.rotation.x = -Math.PI / 2;
      road.position.set(x, 0.012, 0);
      road.receiveShadow = true;
      group.add(road);
      this.addDashedLine(group, [new THREE.Vector3(x, 0.03, -68), new THREE.Vector3(x, 0.03, 68)]);
    }

    const lawnMaterial = new THREE.MeshStandardMaterial({ color: '#123a32', roughness: 1, metalness: 0 });
    const lawns: Array<[number, number, number, number]> = [
      [-80, -60, 30, 18],
      [80, -58, 20, 16],
      [-80, 58, 24, 18],
      [80, 60, 22, 16],
    ];
    for (const [x, z, width, depth] of lawns) {
      const lawn = new THREE.Mesh(new THREE.PlaneGeometry(width, depth), lawnMaterial);
      lawn.rotation.x = -Math.PI / 2;
      lawn.position.set(x, 0.008, z);
      lawn.receiveShadow = true;
      group.add(lawn);
    }

    const treePositions: Array<[number, number, number]> = [
      [-83, -61, 1], [-74, -57, 0.85], [-66, -62, 0.75], [83, -57, 0.9],
      [76, -61, 0.7], [-81, 57, 0.9], [-72, 61, 0.75], [82, 61, 0.8],
    ];
    for (const [x, z, scale] of treePositions) this.addTree(group, x, z, scale);

    const perimeter = new THREE.LineLoop(
      new THREE.BufferGeometry().setFromPoints([
        new THREE.Vector3(-96, 0.02, -70),
        new THREE.Vector3(96, 0.02, -70),
        new THREE.Vector3(96, 0.02, 70),
        new THREE.Vector3(-96, 0.02, 70),
      ]),
      new THREE.LineBasicMaterial({ color: '#1e3a5f', transparent: true, opacity: 0.6 }),
    );
    group.add(perimeter);
  }

  private addDashedLine(group: THREE.Group, points: THREE.Vector3[]): void {
    const line = new THREE.Line(
      new THREE.BufferGeometry().setFromPoints(points),
      new THREE.LineDashedMaterial({ color: '#315577', dashSize: 1.8, gapSize: 1.5, transparent: true, opacity: 0.65 }),
    );
    line.computeLineDistances();
    group.add(line);
  }

  private addLeader(group: THREE.Group, from: THREE.Vector3, to: THREE.Vector3, color: string): void {
    const line = new THREE.Line(
      new THREE.BufferGeometry().setFromPoints([from, to]),
      new THREE.LineBasicMaterial({ color, transparent: true, opacity: 0.75 }),
    );
    group.add(line);
  }

  private addTree(group: THREE.Group, x: number, z: number, scale: number): void {
    const tree = new THREE.Group();
    const trunk = new THREE.Mesh(
      new THREE.CylinderGeometry(0.28 * scale, 0.36 * scale, 2.2 * scale, 6),
      new THREE.MeshStandardMaterial({ color: '#4b3b2f', roughness: 1 }),
    );
    trunk.position.y = 1.1 * scale;
    trunk.castShadow = true;
    const canopy = new THREE.Mesh(
      new THREE.ConeGeometry(1.7 * scale, 3.6 * scale, 7),
      new THREE.MeshStandardMaterial({ color: '#1f6f52', roughness: 0.9, flatShading: true }),
    );
    canopy.position.y = 3.3 * scale;
    canopy.castShadow = true;
    tree.add(trunk, canopy);
    tree.position.set(x, 0, z);
    group.add(tree);
  }

  private buildProcedural(): void {
    if (this.disposed || this.authorized) return;
    this.disposeGroup(this.dataGroup);
    this.buildingObjects.clear();

    const ground = new THREE.Mesh(
      new THREE.PlaneGeometry(200, 150),
      new THREE.MeshStandardMaterial({ color: '#0d1b2e', roughness: 1, metalness: 0 }),
    );
    ground.rotation.x = -Math.PI / 2;
    ground.position.y = -0.05;
    ground.receiveShadow = true;
    this.dataGroup.add(ground);

    const gridPoints: number[] = [];
    for (let x = -90; x <= 90; x += 10) gridPoints.push(x, 0.01, -60, x, 0.01, 60);
    for (let z = -60; z <= 60; z += 10) gridPoints.push(-90, 0.01, z, 90, 0.01, z);
    const gridGeometry = new THREE.BufferGeometry();
    gridGeometry.setAttribute('position', new THREE.Float32BufferAttribute(gridPoints, 3));
    const grid = new THREE.LineSegments(gridGeometry, new THREE.LineBasicMaterial({ color: '#1e3350', transparent: true, opacity: 0.65 }));
    this.dataGroup.add(grid);
    this.buildEnvironment(this.dataGroup);

    for (const building of this.buildings) {
      const x = (building.x - 500) * 0.18;
      const z = (building.y - 340) * 0.18;
      const width = Math.max(building.w * 0.18, 5);
      const depth = Math.max(building.d * 0.18, 4);
      const height = Math.max(building.h * 0.2, 4);
      const model = createBuildingModel(building, width, depth, height);
      model.group.position.set(x, 0, z);
      model.group.userData.buildingName = building.name;
      this.dataGroup.add(model.group);

      const plate = new THREE.Mesh(
        new THREE.PlaneGeometry(width + 3.4, depth + 3.4),
        new THREE.MeshBasicMaterial({ color: building.color, transparent: true, opacity: 0.13, depthWrite: false }),
      );
      plate.rotation.x = -Math.PI / 2;
      plate.position.set(0, 0.02, 0);
      model.group.add(plate);

      const labelEl = this.makeLabel(building);
      const label = new CSS2DObject(labelEl);
      label.position.set(0, model.topY + 2.4, 0);
      label.center.set(0.5, 1);
      model.group.add(label);

      const markerEls: HTMLDivElement[] = [];
      const reviewCount = building.shadow + building.needsReview;
      if (building.approvals > 0) {
        const markerX = -width / 2 - 2.8;
        const el = this.makeMarker(building, 'approval', building.approvals);
        markerEls.push(el);
        const marker = new CSS2DObject(el);
        marker.position.set(markerX, model.topY + 0.9, 0);
        marker.center.set(0.5, 1);
        model.group.add(marker);
        this.addLeader(model.group, new THREE.Vector3(-width / 2, model.eaveY + 0.1, 0), new THREE.Vector3(markerX, model.topY + 0.7, 0), '#ef4444');
      }
      if (reviewCount > 0) {
        const markerX = width / 2 + 2.8;
        const el = this.makeMarker(building, 'review', reviewCount);
        markerEls.push(el);
        const marker = new CSS2DObject(el);
        marker.position.set(markerX, model.topY + 0.9, 0);
        marker.center.set(0.5, 1);
        model.group.add(marker);
        this.addLeader(model.group, new THREE.Vector3(width / 2, model.eaveY + 0.1, 0), new THREE.Vector3(markerX, model.topY + 0.7, 0), '#f59e0b');
      }

      this.buildingObjects.set(building.name, {
        group: model.group,
        bodyMaterial: model.bodyMaterial,
        baseColor: model.baseColor,
        roofMaterial: model.roofMaterial,
        roofColor: model.roofColor,
        outline: model.outline,
        outlineMaterial: model.outlineMaterial,
        width,
        depth,
        plate: plate.material as THREE.MeshBasicMaterial,
        labelEl,
        markerEls,
      });
    }

    this.applyStyles();
    if (!this.hasFitted) {
      this.fitCamera();
      this.hasFitted = true;
    }
    if (!this.modelPending) this.onStatus(this.authorized ? 'authorized' : 'procedural');
  }

  private makeLabel(building: Building): HTMLDivElement {
    const label = document.createElement('div');
    label.className = 'campus-3d-label';
    const name = document.createElement('strong');
    name.textContent = building.name.length > 9 ? `${building.name.slice(0, 9)}…` : building.name;
    const count = document.createElement('span');
    count.textContent = `${building.total} 台`;
    label.append(name, count);
    label.title = `${building.name} · ${building.zone} · ${building.total} 台资产`;
    label.setAttribute('role', 'button');
    label.tabIndex = 0;
    label.setAttribute('aria-label', `${building.name}，${building.total} 台资产，影子 ${building.shadow}，待复核 ${building.needsReview}`);
    label.addEventListener('click', (event) => {
      event.stopPropagation();
      this.onSelect(building.name);
    });
    label.addEventListener('keydown', (event) => {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      event.preventDefault();
      this.onSelect(building.name);
    });
    return label;
  }

  private makeMarker(building: Building, tone: 'approval' | 'review', count: number): HTMLDivElement {
    const marker = document.createElement('div');
    marker.className = `campus-3d-marker is-${tone}`;
    marker.textContent = markerText(count);
    marker.title = tone === 'approval'
      ? `${building.name}：待审批处置 ${count} 项`
      : `${building.name}：影子资产/待复核 ${count} 项`;
    marker.setAttribute('role', 'button');
    marker.tabIndex = 0;
    marker.setAttribute('aria-label', marker.title);
    marker.addEventListener('click', (event) => {
      event.stopPropagation();
      this.onSelect(building.name);
    });
    marker.addEventListener('keydown', (event) => {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      event.preventDefault();
      this.onSelect(building.name);
    });
    return marker;
  }

  private buildAnchors(manifest?: CampusManifest): void {
    this.anchorPositions.clear();
    this.nodeToBuilding.clear();
    for (const item of manifest?.buildings ?? []) {
      if (!item?.name) continue;
      if (item.node) this.nodeToBuilding.set(item.node, item.name);
      if (Array.isArray(item.position) && item.position.length === 3) {
        this.anchorPositions.set(item.name, new THREE.Vector3(item.position[0], item.position[1], item.position[2]));
      }
    }
    for (const building of this.buildings) {
      if (this.anchorPositions.has(building.name)) continue;
      let match: THREE.Object3D | undefined;
      this.modelGroup.traverse((object) => {
        if (match || !object.name) return;
        if (object.name === building.name || object.name.includes(building.name)) match = object;
      });
      if (!match) continue;
      const box = new THREE.Box3().setFromObject(match);
      if (box.isEmpty()) continue;
      const anchor = box.getCenter(new THREE.Vector3());
      anchor.y = box.max.y + 1;
      this.anchorPositions.set(building.name, anchor);
      this.nodeToBuilding.set(match.name, building.name);
    }
    this.refreshAnchors();
  }

  private refreshAnchors(): void {
    this.scene.remove(this.anchorGroup);
    this.disposeGroup(this.anchorGroup);
    this.anchors.clear();
    this.anchorGroup = new THREE.Group();
    this.scene.add(this.anchorGroup);
    for (const building of this.buildings) {
      const position = this.anchorPositions.get(building.name);
      if (!position) continue;
      const labelEl = this.makeLabel(building);
      const label = new CSS2DObject(labelEl);
      label.position.copy(position);
      label.center.set(0.5, 1);
      this.anchorGroup.add(label);

      const markerEls: HTMLDivElement[] = [];
      const reviewCount = building.shadow + building.needsReview;
      if (building.approvals > 0) {
        const el = this.makeMarker(building, 'approval', building.approvals);
        markerEls.push(el);
        const marker = new CSS2DObject(el);
        marker.position.copy(position).add(new THREE.Vector3(reviewCount > 0 ? -3 : 3, -1.4, 0));
        marker.center.set(0.5, 1);
        this.anchorGroup.add(marker);
      }
      if (reviewCount > 0) {
        const el = this.makeMarker(building, 'review', reviewCount);
        markerEls.push(el);
        const marker = new CSS2DObject(el);
        marker.position.copy(position).add(new THREE.Vector3(3, -1.4, 0));
        marker.center.set(0.5, 1);
        this.anchorGroup.add(marker);
      }
      this.anchors.set(building.name, { labelEl, markerEls });
    }
    this.applyStyles();
  }

  private applyStyles(): void {
    for (const [name, object] of this.buildingObjects) {
      const selected = name === this.selectedName;
      const hovered = name === this.hoveredName;
      object.bodyMaterial.color.set(selected ? SELECTED_COLOR : hovered ? HOVER_COLOR : object.baseColor);
      object.roofMaterial.color.copy(selected ? SELECTED_ROOF : object.roofColor);
      object.outlineMaterial.color.set(selected ? '#93c5fd' : hovered ? '#60a5fa' : '#3b82f6');
      object.outlineMaterial.opacity = selected ? 1 : hovered ? 0.7 : 0.3;
      object.plate.opacity = selected ? 0.28 : hovered ? 0.2 : 0.13;
      object.labelEl.classList.toggle('is-selected', selected);
      object.markerEls.forEach((element) => element.classList.toggle('is-selected', selected));
    }
    for (const [name, object] of this.anchors) {
      object.labelEl.classList.toggle('is-selected', name === this.selectedName);
      object.markerEls.forEach((element) => element.classList.toggle('is-selected', name === this.selectedName));
    }
    const selectedObject = this.selectedName ? this.buildingObjects.get(this.selectedName) : undefined;
    if (selectedObject && !this.authorized) {
      const radius = Math.max(selectedObject.width, selectedObject.depth) / 2 + 2.4;
      this.selectionRing.visible = true;
      this.selectionRing.position.set(selectedObject.group.position.x, 0.03, selectedObject.group.position.z);
      this.selectionRing.scale.set(radius, radius, 1);
    } else {
      this.selectionRing.visible = false;
    }
  }

  private pickName(event: PointerEvent): string | undefined {
    const rect = this.renderer.domElement.getBoundingClientRect();
    if (!rect.width || !rect.height) return undefined;
    this.pointer.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
    this.pointer.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;
    this.raycaster.setFromCamera(this.pointer, this.camera);
    const roots = this.authorized ? [this.modelGroup] : [this.dataGroup];
    const hits = this.raycaster.intersectObjects(roots, true);
    for (const hit of hits) {
      let object: THREE.Object3D | null = hit.object;
      while (object) {
        if (object.userData?.buildingName) return String(object.userData.buildingName);
        const mapped = this.nodeToBuilding.get(object.name);
        if (mapped) return mapped;
        if (this.buildings.some((building) => building.name === object!.name)) return object.name;
        object = object.parent;
      }
    }
    return undefined;
  }

  private fitCamera(): void {
    const box = new THREE.Box3();
    if (this.authorized) {
      box.setFromObject(this.modelGroup);
    } else {
      for (const object of this.buildingObjects.values()) box.expandByObject(object.group);
    }
    if (box.isEmpty()) {
      box.setFromObject(this.authorized ? this.modelGroup : this.dataGroup);
    }
    if (box.isEmpty()) return;
    const size = box.getSize(new THREE.Vector3());
    const center = box.getCenter(new THREE.Vector3());
    const maxDimension = Math.max(size.x, size.y, size.z, 1);
    const verticalFov = (this.camera.fov * Math.PI) / 180;
    const horizontalFov = 2 * Math.atan(Math.tan(verticalFov / 2) * Math.max(this.camera.aspect, 0.2));
    const fitHeight = size.y / (2 * Math.tan(verticalFov / 2));
    const fitWidth = Math.max(size.x, size.z) / (2 * Math.tan(horizontalFov / 2));
    const distance = Math.max(fitHeight, fitWidth, maxDimension * 0.5) * 1.08;
    this.controls.target.set(center.x, center.y * 0.7, center.z);
    this.camera.position.set(center.x + distance * 0.68, center.y + distance * 0.55, center.z + distance * 0.82);
    this.camera.near = Math.max(distance / 120, 0.1);
    this.camera.far = distance * 12;
    this.camera.updateProjectionMatrix();
    this.controls.minDistance = maxDimension * 0.55;
    this.controls.maxDistance = maxDimension * 5;
    this.controls.update();
  }

  private disposeGroup(group: THREE.Group): void {
    group.traverse((object) => {
      if (object instanceof CSS2DObject) {
        object.element?.remove();
        return;
      }
      if (object instanceof THREE.Mesh || object instanceof THREE.LineSegments || object instanceof THREE.Line) {
        object.geometry.dispose();
        const material = object.material as THREE.Material | THREE.Material[];
        const dispose = (item: THREE.Material) => {
          const values = Object.values(item as unknown as Record<string, unknown>);
          for (const value of values) if (value instanceof THREE.Texture) value.dispose();
          item.dispose();
        };
        if (Array.isArray(material)) material.forEach(dispose);
        else if (material) dispose(material);
      }
    });
    group.clear();
  }
}

export default function CampusScene3D({ buildings, selectedName, onSelect, onUnavailable }: {
  buildings: Building[];
  selectedName?: string;
  onSelect: (name: string) => void;
  onUnavailable?: (reason: string) => void;
}) {
  const containerRef = useRef<HTMLDivElement>(null);
  const controllerRef = useRef<CampusSceneController | null>(null);
  const onSelectRef = useRef(onSelect);
  const onUnavailableRef = useRef(onUnavailable);
  // 回调同步放进 effect：在渲染期间写 ref 会破坏并发渲染与 StrictMode 的重复渲染语义。
  // useRef 的初值已是最新回调，因此首次挂载不受此 effect 的时序影响。
  useEffect(() => {
    onSelectRef.current = onSelect;
    onUnavailableRef.current = onUnavailable;
  }, [onSelect, onUnavailable]);
  const [status, setStatus] = useState<SceneStatus>('loading');
  const [detail, setDetail] = useState('');

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    let controller: CampusSceneController | null = null;
    try {
      controller = new CampusSceneController(container, {
        onSelect: (name) => onSelectRef.current(name),
        onStatus: (next, reason) => { setStatus(next); setDetail(reason ?? ''); },
      });
      controllerRef.current = controller;
    } catch (error) {
      onUnavailableRef.current?.(String(error));
    }
    return () => {
      controller?.dispose();
      controllerRef.current = null;
    };
  }, []);

  useEffect(() => {
    controllerRef.current?.setBuildings(buildings);
  }, [buildings]);

  useEffect(() => {
    controllerRef.current?.setSelected(selectedName);
  }, [selectedName]);

  const badge = status === 'authorized'
    ? '校方底图'
    : status === 'procedural'
      ? '示意模型'
      : status === 'fallback'
        ? '示意模型 · 授权底图未加载'
        : status === 'unavailable'
          ? '三维不可用'
          : '加载校方底图';

  return (
    <div className="campus-3d" ref={containerRef} role="group" aria-label="校园资产三维沙盘，可使用楼宇标签或下方区域清单选择楼宇">
      <div className={`campus-3d-badge is-${status}`} title={detail}>{badge}</div>
      <div className="campus-3d-controls">
        <Button size="small" onClick={() => controllerRef.current?.topView()}>俯视</Button>
        <Button size="small" onClick={() => controllerRef.current?.resetView()}>复位</Button>
      </div>
      <div className="campus-3d-hint">拖拽旋转 · 滚轮缩放 · 右键/双指平移</div>
    </div>
  );
}
