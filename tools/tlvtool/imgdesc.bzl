# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Bazel rule for encoding ImageDescriptor textproto files into binary .pb files."""

load("@protobuf//bazel/common:proto_info.bzl", "ProtoInfo")

def _imgdesc_textproto_to_pb_impl(ctx):
    src = ctx.file.src
    out_name = ctx.attr.out if ctx.attr.out else ctx.label.name + ".pb"
    out = ctx.actions.declare_file(out_name)
    proto_info = ctx.attr.proto[ProtoInfo]

    args = ctx.actions.args()
    args.add(ctx.executable._protoc)
    args.add(ctx.attr.message)
    args.add_joined(
        proto_info.transitive_descriptor_sets,
        join_with = ctx.configuration.host_path_separator,
    )
    args.add(src)
    args.add(out)

    ctx.actions.run_shell(
        inputs = depset(
            direct = [src],
            transitive = [proto_info.transitive_descriptor_sets],
        ),
        tools = [ctx.executable._protoc],
        outputs = [out],
        arguments = [args],
        command = '"$1" --encode="$2" --descriptor_set_in="$3" < "$4" > "$5"',
        mnemonic = "ImgDescTextprotoToPb",
        progress_message = "Encoding ImageDescriptor textproto %{input} to %{output}",
    )

    return [DefaultInfo(files = depset([out]))]

_imgdesc_textproto_to_pb = rule(
    implementation = _imgdesc_textproto_to_pb_impl,
    attrs = {
        "src": attr.label(
            mandatory = True,
            allow_single_file = [".textproto", ".txtpb"],
            doc = "Input ImageDescriptor textproto file.",
        ),
        "out": attr.string(
            default = "",
            doc = "Optional output .pb filename (defaults to <name>.pb).",
        ),
        "message": attr.string(
            default = "openprot.imgdesc.ImageDescriptor",
            doc = "Fully qualified Protobuf message name for protoc --encode.",
        ),
        "proto": attr.label(
            default = Label("//shared/openprot/proto:imgdesc_proto"),
            providers = [ProtoInfo],
            doc = "The proto_library target defining the message schema.",
        ),
        "_protoc": attr.label(
            default = Label("@protobuf//:protoc"),
            executable = True,
            cfg = "exec",
        ),
    },
    doc = "Encodes a textproto file into a binary protobuf (.pb) using protoc --encode.",
)

def imgdesc_textproto_to_pb(
        name,
        src,
        out = "",
        message = "openprot.imgdesc.ImageDescriptor",
        proto = Label("//shared/openprot/proto:imgdesc_proto"),
        visibility = None,
        **kwargs):
    """Compiles an ImageDescriptor .textproto file into a binary .pb file.

    Args:
        name: Name of the target.
        src: Input .textproto or .txtpb file label.
        out: Optional output filename (defaults to `<name>.pb`).
        message: Fully qualified Protobuf message name (default `openprot.imgdesc.ImageDescriptor`).
        proto: `proto_library` target defining the message schema.
        visibility: Target visibility.
        **kwargs: Additional rule attributes.
    """
    _imgdesc_textproto_to_pb(
        name = name,
        src = src,
        out = out,
        message = message,
        proto = proto,
        visibility = visibility,
        **kwargs
    )
