# Offer commands only at the command position or immediately after help.
function __hushporter_wants_command
    set -l words (commandline -opc)
    switch (count $words)
        case 1
            return 0
        case 2
            test "$words[2]" = help
            return $status
        case '*'
            return 1
    end
end

set -l commands \
    add agents api app audit backup browser bw check claude \
    connect doctor export export-bitwarden fill find forget gate generate handover has \
    help honeytoken hours import incident integrations license list lock mark mcp pass pg put \
    receipts receive recovery relay rename restore rule run scan scope scrub \
    setup snapshot ssh-agent ssh-ca ssh-cert status store sync team uninstall unlock \
    update
complete -c hushporter -n __hushporter_wants_command -f -a "$commands"
