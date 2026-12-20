import { Fragment } from 'react'
import './AiText.css'

const HEADING = /^(#{2,3})\s+(.+)$/
const BULLET = /^[-*]\s+(.+)$/
const NUMBERED = /^(\d+)\.\s+(.+)$/

// Turns the AI's Markdown into blocks: headings, lists and paragraphs. Anything else stays plain text.
function parseBlocks(text) {
  const blocks = []
  let current = null

  function flush() {
    if (current) blocks.push(current)
    current = null
  }

  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim()
    let match
    if (!line) {
      flush()
    } else if ((match = line.match(HEADING))) {
      flush()
      blocks.push({ type: match[1].length === 2 ? 'h3' : 'h4', text: match[2] })
    } else if ((match = line.match(BULLET))) {
      if (current?.type !== 'ul') {
        flush()
        current = { type: 'ul', items: [] }
      }
      current.items.push(match[1])
    } else if ((match = line.match(NUMBERED))) {
      if (current?.type !== 'ol') {
        flush()
        current = { type: 'ol', start: Number(match[1]), items: [] }
      }
      current.items.push(match[2])
    } else {
      if (current?.type !== 'p') {
        flush()
        current = { type: 'p', lines: [] }
      }
      current.lines.push(line)
    }
  }
  flush()
  return blocks
}

function renderInline(text) {
  return text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((part, index) => {
    if (part.length > 4 && part.startsWith('**') && part.endsWith('**')) return <strong key={index} className="ai-strong">{part.slice(2, -2)}</strong>
    if (part.length > 2 && part.startsWith('`') && part.endsWith('`')) return <code key={index} className="ai-code">{part.slice(1, -1)}</code>
    return part
  })
}

function AiText({ text }) {
  return (
    <div className="ai-text">
      {parseBlocks(text).map((block, index) => {
        if (block.type === 'h3') return <h3 key={index} className="ai-h3">{renderInline(block.text)}</h3>
        if (block.type === 'h4') return <h4 key={index} className="ai-h4">{renderInline(block.text)}</h4>
        if (block.type === 'ul') {
          return <ul key={index} className="ai-list">{block.items.map((item, itemIndex) => <li key={itemIndex}>{renderInline(item)}</li>)}</ul>
        }
        if (block.type === 'ol') {
          return <ol key={index} className="ai-list" start={block.start}>{block.items.map((item, itemIndex) => <li key={itemIndex}>{renderInline(item)}</li>)}</ol>
        }
        return (
          <p key={index} className="ai-p">
            {block.lines.map((line, lineIndex) => (
              <Fragment key={lineIndex}>
                {lineIndex > 0 && <br />}
                {renderInline(line)}
              </Fragment>
            ))}
          </p>
        )
      })}
    </div>
  )
}

export default AiText
