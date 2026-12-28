import React, { useState } from 'react';
import { Plus, Tag as TagIcon, X } from 'lucide-react';
import type { Entity, GraphResponse, IocRelation, MitreTechnique, Tag } from '../../lib/types';
import { ThreatGraph } from '../ThreatGraph';
import { GlossaryTooltip } from '../GlossaryTooltip';

const RELATION_TYPES = [
  'delivers',
  'belongs-to',
  'uses',
  'attributed-to',
  'communicates-with',
  'hosts',
] as const;

const CONFIDENCE_LEVELS = ['HIGH', 'MEDIUM', 'LOW'] as const;

export interface AddRelationPayload {
  entityId: number;
  relationType: string;
  confidence: string;
}

export interface IocContextTabProps {
  iocId: number;
  tags: Tag[];
  mitreTechniques: MitreTechnique[];
  relations: IocRelation[];
  mitreCatalog: MitreTechnique[];
  entities: Entity[];
  graph: GraphResponse | null;
  graphDepth: 1 | 2;
  loadingGraph: boolean;
  onGraphDepthChange: (depth: 1 | 2) => void;
  onAddTag: (name: string) => Promise<boolean>;
  onRemoveTag: (tagId: number) => Promise<void>;
  onAddMitre: (techniqueId: string) => Promise<boolean>;
  onRemoveMitre: (techniqueId: string) => Promise<void>;
  onAddRelation: (payload: AddRelationPayload) => Promise<boolean>;
  onRemoveRelation: (relationId: number) => Promise<void>;
}

export const IocContextTab: React.FC<IocContextTabProps> = ({
  iocId,
  tags,
  mitreTechniques,
  relations,
  mitreCatalog,
  entities,
  graph,
  graphDepth,
  loadingGraph,
  onGraphDepthChange,
  onAddTag,
  onRemoveTag,
  onAddMitre,
  onRemoveMitre,
  onAddRelation,
  onRemoveRelation,
}) => {
  const [newTag, setNewTag] = useState('');
  const [selectedMitre, setSelectedMitre] = useState('');
  const [relEntityId, setRelEntityId] = useState('');
  const [relType, setRelType] = useState<string>(RELATION_TYPES[0]);
  const [relConf, setRelConf] = useState<string>('MEDIUM');

  const handleTagSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newTag.trim();
    if (!trimmed) return;
    if (await onAddTag(trimmed)) {
      setNewTag('');
    }
  };

  const handleMitreAdd = async () => {
    if (!selectedMitre) return;
    if (await onAddMitre(selectedMitre)) {
      setSelectedMitre('');
    }
  };

  const handleRelationSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!relEntityId) return;
    const ok = await onAddRelation({
      entityId: Number(relEntityId),
      relationType: relType,
      confidence: relConf,
    });
    if (ok) {
      setRelEntityId('');
    }
  };

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Tags */}
        <div className="soc-card p-4 space-y-3">
          <h3 className="text-sm font-semibold text-white flex items-center gap-1.5">
            <TagIcon className="h-4 w-4 text-cyan-400" /> Tags
          </h3>
          <div className="flex flex-wrap gap-1.5 min-h-[32px]">
            {tags.length === 0 ? (
              <span className="text-xs text-slate-500">Chưa có tag nào.</span>
            ) : (
              tags.map((tag) => (
                <span
                  key={tag.id}
                  className="inline-flex items-center gap-1 rounded-full bg-surface border border-border px-2.5 py-1 text-xs font-mono text-slate-200"
                >
                  #{tag.name}
                  <button
                    type="button"
                    onClick={() => void onRemoveTag(tag.id)}
                    className="text-slate-500 hover:text-rose-400"
                    aria-label={`Xóa tag ${tag.name}`}
                  >
                    <X className="h-3 w-3" />
                  </button>
                </span>
              ))
            )}
          </div>
          <form onSubmit={(e) => void handleTagSubmit(e)} className="flex gap-2">
            <input
              value={newTag}
              onChange={(e) => setNewTag(e.target.value)}
              placeholder="Thêm tag mới..."
              className="soc-input text-xs py-1.5"
            />
            <button
              type="submit"
              disabled={!newTag.trim()}
              className="soc-btn-secondary text-xs py-1.5 px-3"
              aria-label="Thêm tag"
            >
              <Plus className="h-3.5 w-3.5" />
            </button>
          </form>
        </div>

        {/* MITRE ATT&CK */}
        <div className="soc-card p-4 space-y-3">
          <h3 className="text-sm font-semibold text-white flex items-center">
            MITRE ATT&CK
            <GlossaryTooltip termKey="MITRE" />
          </h3>
          <div className="space-y-1.5 min-h-[32px]">
            {mitreTechniques.length === 0 ? (
              <span className="text-xs text-slate-500">Chưa gắn kỹ thuật nào.</span>
            ) : (
              mitreTechniques.map((tech) => (
                <div
                  key={tech.id}
                  className="flex items-start justify-between gap-2 rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-1.5 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-mono font-semibold text-emerald-300">
                      {tech.id} — {tech.name}
                    </div>
                    <div className="text-[10px] text-emerald-200/70">{tech.tactic}</div>
                  </div>
                  <button
                    type="button"
                    onClick={() => void onRemoveMitre(tech.id)}
                    className="text-slate-400 hover:text-rose-400 shrink-0"
                    aria-label={`Gỡ kỹ thuật ${tech.id}`}
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
          <div className="flex gap-2">
            <select
              value={selectedMitre}
              onChange={(e) => setSelectedMitre(e.target.value)}
              className="soc-select text-xs py-1.5 flex-1 min-w-0"
            >
              <option value="">Chọn kỹ thuật MITRE...</option>
              {mitreCatalog.map((tech) => (
                <option key={tech.id} value={tech.id}>
                  {tech.id} — {tech.name} ({tech.tactic})
                </option>
              ))}
            </select>
            <button
              type="button"
              disabled={!selectedMitre}
              onClick={() => void handleMitreAdd()}
              className="soc-btn-secondary text-xs py-1.5 px-3"
              aria-label="Gắn kỹ thuật MITRE"
            >
              <Plus className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* Entity Relations */}
        <div className="soc-card p-4 space-y-3">
          <h3 className="text-sm font-semibold text-white">Liên kết Thực thể CTI</h3>
          <div className="space-y-1.5 max-h-36 overflow-y-auto min-h-[32px]">
            {relations.length === 0 ? (
              <span className="text-xs text-slate-500">Chưa có liên kết nào.</span>
            ) : (
              relations.map((rel) => (
                <div
                  key={rel.id}
                  className="flex items-center justify-between gap-2 rounded-lg border border-border bg-surface/60 px-2.5 py-1.5 text-xs"
                >
                  <div className="min-w-0 truncate">
                    <span className="font-mono text-[10px] text-amber-300 mr-1.5">
                      {rel.relationType}
                    </span>
                    <span className="font-semibold text-slate-100">{rel.entityName}</span>
                    <span className="text-[10px] text-slate-500 ml-1">({rel.entityType})</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => void onRemoveRelation(rel.id)}
                    className="text-slate-500 hover:text-rose-400 shrink-0"
                    aria-label={`Xóa liên kết ${rel.entityName}`}
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
          <form onSubmit={(e) => void handleRelationSubmit(e)} className="space-y-2">
            <select
              value={relEntityId}
              onChange={(e) => setRelEntityId(e.target.value)}
              className="soc-select text-xs py-1.5 w-full"
            >
              <option value="">Chọn Malware / Campaign / Actor...</option>
              {entities.map((ent) => (
                <option key={ent.id} value={ent.id}>
                  [{ent.type}] {ent.name}
                </option>
              ))}
            </select>
            <div className="flex gap-2">
              <select
                value={relType}
                onChange={(e) => setRelType(e.target.value)}
                className="soc-select text-xs py-1.5 flex-1"
              >
                {RELATION_TYPES.map((rt) => (
                  <option key={rt} value={rt}>
                    {rt}
                  </option>
                ))}
              </select>
              <select
                value={relConf}
                onChange={(e) => setRelConf(e.target.value)}
                className="soc-select text-xs py-1.5 w-24"
              >
                {CONFIDENCE_LEVELS.map((level) => (
                  <option key={level} value={level}>
                    {level}
                  </option>
                ))}
              </select>
              <button
                type="submit"
                disabled={!relEntityId}
                className="soc-btn-secondary text-xs py-1.5 px-3"
                aria-label="Thêm liên kết thực thể"
              >
                <Plus className="h-3.5 w-3.5" />
              </button>
            </div>
          </form>
        </div>
      </div>

      <div className="space-y-2">
        <h3 className="text-sm font-semibold text-white">Threat Graph (Đồ thị mối đe dọa)</h3>
        <ThreatGraph
          nodes={graph?.nodes || []}
          edges={graph?.edges || []}
          truncated={graph?.truncated}
          depth={graphDepth}
          onDepthChange={onGraphDepthChange}
          loading={loadingGraph}
          rootNodeId={`ioc:${iocId}`}
        />
      </div>
    </div>
  );
};
